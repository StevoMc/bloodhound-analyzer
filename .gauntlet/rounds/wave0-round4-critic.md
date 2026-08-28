# Wave 0 · Round 4 · Agent 1 verdict: CHANGES REQUIRED

All gates green — `ruff` 0, `ruff format --check` 0, `mypy` 0, `pytest` 0
(372 passed), `pytest --cov` 0 (73.17% vs floor 73), `make check` 0,
`uv sync --locked` 0. Ratchet raised 72 → 73. No `skip`/`xfail`/blanket
`pragma: no cover`/`type: ignore` added — one of each was *removed*. No test
deleted: master's 109 node IDs are a strict subset of the branch's 222.

Every finding below is a functional defect, not a gate failure.

---

## HIGH 1 — `utils/redaction.py:142` — `sanitize_url` republishes the password's leading segment as a port

`netloc = host if port is None else f"{host}:{port}"` rebuilds the netloc from
`urlsplit`, which for a `/`-containing password reads `neo4j:2024` as host:port.
Executed with the round-3 reproduction URL
`-b 'bolt://neo4j:2024/Summer!@dc01.corp.local:7687' -p '2024/Summer!' --report all`:

`2024` — the first segment of the password — is written to disk in six places:

- `meta.json:9`, `:17` → `"bolt_url": "bolt://neo4j:2024"`
- `report.json:9`, `:17` — same
- `report.md:15` → `| Bolt URL | bolt://neo4j:2024 |`
- `report.txt:13` → `Bolt URL       bolt://neo4j:2024`
- `report.html:361` — `<dd class='mono'>` **and** the embedded `#bha-data` JSON
- the `--log-file` log line 3 → `Successfully connected to Neo4j at bolt://neo4j:2024`

`_strip_secrets` cannot catch it: the registered secret is the whole string
`2024/Summer!`, and only the prefix appears. Sinks: `main.py:222` (`_mask_value`),
`main.py:330` (`RunMeta.bolt_url`), `utils/neo4j.py:63` (`safe_url`, reused at
`:77`, `:89`).

**This is the same defect round 3 rejected, narrowed rather than closed.** It
simultaneously destroys the real host `dc01.corp.local` and the real port `7687`
— the inverse failure in the same line.

## HIGH 2 — `main.py:337` and `main.py:293` — the fixes for round-3 CRITICAL 1 and 2 have no biting test

Two mutations, each applied to a scratch copy, full suite run:

- **Mutation A** — `main.py:337` `return _redact_meta(meta, secrets)` → `return meta`,
  deleting the entire central `RunMeta` redaction that closed CRITICAL 1 → **372 passed**.
- **Mutation B** — `main.py:293` `return [_strip_secrets(token, secrets) for token in redacted]`
  → `return redacted`, deleting the by-value argv layer → **372 passed**.

The tests written to close those findings — `tests/test_main.py:804-812`,
`:870-885`, `:497-522`, and `tests/test_redaction.py:313-315` — all assert only
*"the full secret string is absent"*, which `sanitize_url` already guarantees for
every URL they parametrise. **They pass vacuously.** The layer the round-3 verdict
demanded is unexercised.

For contrast, `tests/test_redaction.py:210-244` **does** bite: removing the lock
snapshot at `utils/redaction.py:89-92` fails it with `RuntimeError: dictionary
changed size during iteration`. That is what the CRITICAL 1/2 tests must look like.

## HIGH 3 — `main.py:305-312` — `_redact_meta` corrupts every string field, with no proven security value

The loop substring-replaces each registered secret across **all** `RunMeta`
string fields, including `started_at`, `finished_at`, `tool_version` and `host`.
Executed end-to-end:

| Password | Effect in report.md/json/html/txt and the log |
| --- | --- |
| `7687` | `bolt://dc01.corp.local:***` — port destroyed |
| `neo4j` (the Neo4j default) | `***://dc01.corp.local:7687` — scheme destroyed; every logger name becomes `utils.***` |
| `2026` | `Started ***-08-28T18:21:29+00:00`; every log asctime becomes `***-08-28 …` |
| `kali` (the hostname) | `Host ***`; every path in the log becomes `/home/***/…` |

Per HIGH 2, deleting this function changes nothing any test can detect. Its only
demonstrated effect is silent corruption of the timestamps, scheme, port and host
an operator reads during incident triage.

---

## MEDIUM 4 — `utils/redaction.py:45,108-114` + `cli.py:74-89` — a space in a URL-embedded password defeats resolution entirely
`_BOLT_URL_RE` captures `(?P<rest>\S*)`, stopping at the first whitespace.
`cli._bolt_url('bolt://neo4j:pa ss@dc01:7687')` returns **ACCEPTED** (urlsplit
finds host `dc01`, port 7687), yet `userinfo_password` returns `''` and `redact()`
leaves the raw URL byte-identical. Nothing is ever registered. The docstring at
`tests/test_main.py:870-874` states the invariant "for every `-b` value the CLI
accepts, the embedded credential is resolved" — that invariant is false, and
`_CREDENTIAL_URLS` (`tests/test_main.py:829-839`) contains no whitespace case.
Currently non-exploitable only because py2neo 2021.2.4 strips auth from its own
error text — a third-party implementation detail this codebase does not control.

## MEDIUM 5 — `utils/redaction.py:53-57` — the minimum-length guard was deleted, not fixed
Round-3 MEDIUM 9 was that `_MIN_SECRET_LEN = 3` was applied *asymmetrically*. The
fix removed the floor entirely. A one-character password is now registered and
blind-replaced everywhere:
`register_secret('e')` → `'2026-08-28 - utils.n***o4j - INFO - Succ***ssfully conn***ct***d to …'`
`tests/test_redaction.py:192-199` pins `["a","ab"]` as masked and asserts nothing
about collateral damage. The asymmetry was traded for unbounded over-redaction;
neither direction has a bound.

## MEDIUM 6 — `utils/redaction.py:111` + `tests/test_redaction.py:112` — inverted expectation registers a non-secret
The parametrisation changed from `("bolt://dc01:7687/path@x", "")` to
`("bolt://dc01:7687/path@x", "7687/path")`. A credential-free `host:port/path@x`
is now resolved as a password and pushed into the process-global registry by
`main.py:269`, after which `redact()` masks that literal in every log line for the
life of the run. Legitimate URL structure becomes a "secret".

## MEDIUM 7 — `utils/redaction.py:88` — the userinfo sweep deletes service-account identities from logs
`_USERINFO_RE.sub(r"\g<scheme>", text)` runs unconditionally on every record:
`'ldap://svc_sql@dc01.corp.local'` → `'ldap://dc01.corp.local'`;
`'see https://wiki@corp/runbook'` → `'see https://corp/runbook'`.
The account name in an LDAP/HTTP URL is exactly the datum an operator needs.
Round-3 MEDIUM 8 is closed for the IPv6 case; this residue is new to the branch.

## MEDIUM 8 — `utils/reporters/txt_reporter.py:19-35` — the ANSI fix landed on the meta block and skipped the finding sink
Round-3 LOW was closed by adding `strip_ansi` at line 57. `_format_finding_line`
at lines 19-35 — rendering `title`, `source`, `target`, `domain`, `flags`,
`detail`, `extra`, all attacker-controlled AD input — still passes them raw:
`b'  - \x1b[2J\x1b[HWIPED | source=\x1b]0;pwned\x07host | \x1b[31mRED\x1b[0m'`.
`\x1b[2J\x1b[H` clears the operator's terminal on `cat report.txt`. Pre-existing on
master, but the bar names ANSI injection explicitly and the partial fix makes the
file look covered. No test asserts ANSI is stripped from a finding.

## MEDIUM 9 — `utils/redaction.py:117-143` — the URL path is dropped unconditionally
`sanitize_url` no longer emits `parts.path` (master's `main.py:115` did).
`bolt://dc01:7687/neo4j` becomes `bolt://dc01:7687` in `RunMeta.bolt_url`, in
`argv`, in the connect-success log and in the Neo4j error message.
`tests/test_redaction.py:318-320` pins the loss as intended. Which database was
queried is no longer recorded anywhere.

## MEDIUM 10 — `main.py:172-186` — the log handler is never detached
`_attach_log_file` appends to the root logger with no removal path. The refcount
design at `utils/redaction.py:47-49` exists precisely because `main()` is
importable and may run twice; a second run duplicates every record into the first
run's file and leaks the descriptor. No test covers two attaches.

## LOW
- `tests/test_project_gates.py:32-39` — the CI guard is a substring check.
  `branches: [ master ]` (with spaces) or a block sequence `branches:\n  - master`
  passes it while restoring the exact defect round 3 rejected.
- `main.py:293` — the by-value argv layer is genuinely load-bearing
  (`--log-file /tmp/bhqc-Summer2026!.log` renders `/tmp/bhqc-***.log` with it and
  leaks without it) but no test exercises a secret inside a non-credential token;
  hence mutation B is green.
- `main.py:135` — `stat.S_ISREG` rejects `--log-file /dev/null`. Correct against
  device nodes, but discards a common idiom with no escape hatch.

---

## Round-3 checklist, judged by execution

| Round-3 finding | Status |
| --- | --- |
| CRITICAL 1 — `bolt_url` untouched by the by-value layer | **Appearance only** — full secret gone, prefix published (HIGH 1); no biting test (HIGH 2) |
| CRITICAL 2 — `2024/Summer!` in five formats | **Appearance only** — now `bolt://neo4j:2024` in six artefacts (HIGH 1) |
| HIGH 3 — FIFO hangs | **Closed** — exit 1, `No such device or address`, no hang |
| HIGH 4 — hardlink + `fchmod` | **Closed** — exit 1, `has more than one hard link`; victim content intact, mode 644 |
| HIGH 5 — symlinked parent + TOCTOU | **Closed** — exit 1, `Not a directory`; `dir_fd` walk at `main.py:106-121` plus `fstat`-on-fd at `:132-142` removes the window |
| MEDIUM 6 — escapes to generic handler | **Closed** — all four cases give clean `SystemExit` |
| MEDIUM 7 — `clear_secrets()` global wipe | **Closed** — refcount at `utils/redaction.py:49-69`; race test at `:210` bites under mutation |
| MEDIUM 8 — `/`-sweep corrupts URLs | **Closed** for IPv6; residue remains (MEDIUM 7 above) |
| MEDIUM 9 — `_MIN_SECRET_LEN` asymmetry | **Traded**, not fixed (MEDIUM 5) |
| MEDIUM 10 — CI runs on no branch | **Closed** — `ci.yml:7-8` unfiltered `push:`/`pull_request:` |
| LOW — `['-b','']` | **Closed** — `main.py:222` returns `MASK` |
| LOW — `pragma: no cover` on `isatty` | **Closed** — removed and tested |
| LOW — `userinfo_password` anchored `.match` | **Closed** — `utils/redaction.py:108` uses `.search` |
| LOW — `persist-credentials` | **Closed** — `ci.yml:31` |
| LOW — `txt_reporter` meta `strip_ansi` | **Closed for meta**, sibling sink left open (MEDIUM 8) |

**CI note, stated honestly:** GitHub Actions could not be executed from here.
Verified by execution: `ci.yml` triggers on unfiltered `push:`/`pull_request:`,
`gh` is absent, and both CI steps (`uv sync --locked`, `make check`) exit 0
locally. No workflow run was observed.

**Untouched defences confirmed intact by execution:** CSV leading-quote prefix,
`html.escape(quote=True)`, Markdown pipe + newline escaping, transcript ANSI
stripping, `os.fdopen` atomic writes, resolved output paths, and the
`^[A-Za-z0-9._-]+$` domain allowlist. `queries/constants.py` and `queries/base.py`
changes are quote-style and line-wrap only — no regex semantics altered.

**Working tree:** clean; all experiments ran outside the repo.

VERDICT: CHANGES REQUIRED
