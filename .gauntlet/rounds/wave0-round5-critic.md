# Wave 0 · Round 5 · Agent 1 verdict: PASS

Working tree clean; every experiment ran in a scratch copy outside the repo
(plus `git archive` extracts of `master` and `HEAD~7` for differential checks).

## Tier 1 gate — all green, real exit codes

| Command | Exit | Detail |
|---|---|---|
| `uv run ruff check .` | **0** | All checks passed |
| `uv run ruff format --check .` | **0** | |
| `uv run mypy .` | **0** | no issues in 59 source files |
| `uv run pytest -q` | **0** | **499 passed**, 0 skip/xfail |
| `uv run pytest --cov --cov-report=term-missing -q` | **0** | **74.27%** vs floor **74** |
| `make check` | **0** | |
| `uv sync --locked` | **0** | |

Ratchet raised 73 → 74 (`pyproject.toml:144`). No `skip`/`xfail`/blanket
`pragma: no cover`/`type: ignore` added — the only new suppressions are two
`# noqa: BLE001` in tests, each with a one-line reason. New deps (`pyyaml`,
`types-pyyaml`) are **dev-group only** (`pyproject.toml:75-76`) — not in the
runtime install. Master's 132 test node IDs are a strict subset of HEAD's 499:
**no test lost**. Per-module coverage on every module this diff materially
touched: `main.py` 97%, `cli.py` 94%, `utils/neo4j.py` 99%, `utils/redaction.py`
and `utils/reporters/txt_reporter.py` 100%. (`core.py` sits at 68% but its
entire branch diff is whitespace.)

## Mutation testing — 49 mutations, 43 caught, 6 survived

Caught (suite went red): M1 by-value userinfo location, M2 path retention, M3
no-blind-replace-in-`sanitize_url`, M4 RFC userinfo sweep, M5 registry sweep, M6
longest-first, M7 lock snapshot, M8 `maskable` floor, M9/M10 `userinfo_password`
scoping+anchoring, M11 refcount, M12 formatter frame preservation, M13
`exc_text`, M14 `stack_info`, **M15 by-value argv layer**, **M16 central
`RunMeta` redaction**, M17 raw `bolt_url`, M18 percent-decoded registration, M19
URL credential resolution, M20 shared floor, M21 `_mask_value`, **M22
log-handler detach**, M25 hardlink guard, M27 `fchmod`, M28 `O_NOFOLLOW`, M29
`SystemExit` redaction, M30 `/dev/null` hatch, M31 ambiguity refusal, M32/M33
neo4j sinks, M34 txt ANSI sink, M35 ratchet, M36/M37/M38 CI, M41 abbreviations,
M42 userinfo withhold, M44 `O_NONBLOCK`, M46 ANSI regex breadth, M47
`@`-in-password, M48 malformed-URL guard.

**Round 4's two surviving mutations (A: `return meta`; B: `return redacted`) are
now both caught.** That HIGH is closed for real.

Survived: M23, M24, M26, M39, M40, M43, M45 — see MEDIUM 2, LOW 5, LOW 6, LOW 7.

## Round-4 checklist, judged by execution

| Round-4 finding | Status |
|---|---|
| HIGH 1 — password prefix republished as a port | **Closed.** `-b 'bolt://neo4j:2024%2FSummer!@dc01.corp.local:7687' -p '2024/Summer!' --report all` → `meta.json:"bolt_url":"bolt://dc01.corp.local:7687"`, host and port byte-exact, path kept; grep for `2024/Summer` and `2024%2FSummer` across all 7 artefacts + log: **no hit**. M1/M2/M3 all caught. |
| HIGH 2 — no biting test for the central fixes | **Closed.** M16 and M15 both red. |
| HIGH 3 — `_redact_meta` corrupts every string field | **Closed for `RunMeta` and for the log frame.** Executed with `-p 7687 / neo4j / bolt / 2026 / kali / dc01.corp.local`: `started_at`, `finished_at`, `host`, `tool_version`, `bolt_url` all identical to the benign-password run. Not closed for `argv` — see MEDIUM 1. |
| MEDIUM 4 — space in a URL password | **Closed.** `bolt://neo4j:pa ss@dc01:7687` resolves `pa ss`; also `\t` and `pä§ß`. |
| MEDIUM 5 — deleted minimum-length guard | **Closed.** `_MIN_MASKABLE_LEN = 3` (`utils/redaction.py:61`) shared by both by-value layers; M8 and M20 both red. Executed `-p ab`: `bolt_url` and `argv` still clean (structural removal is un-floored), no log line shredded. |
| MEDIUM 6 — `host:port/path@x` registered as a secret | **Closed.** `userinfo_password` is authority-scoped; M9 red. |
| MEDIUM 7 — userinfo sweep eats service accounts | **Closed.** `ldap://svc_sql@dc01.corp.local` survives verbatim; `ldap://svc_sql:pw@…` → `ldap://svc_sql:***@…`. |
| MEDIUM 8 — ANSI in the finding sink | **Closed.** Hostile finding with `\x1b[2J\x1b[H`, OSC and SGR through all 5 reporters: `report.txt` and `report.transcript.txt` contain **zero** ESC bytes. M34 and M46 red. |
| MEDIUM 9 — URL path dropped | **Closed.** `bolt://host:7687/neo4j` round-trips. |
| MEDIUM 10 — handler never detached | **Closed.** M22 red. |
| LOW — CI substring grep | **Closed.** Workflow is YAML-parsed; M36 (`branches: [ master ]`) red. |
| LOW — argv by-value layer untested | **Closed.** M15 red. |
| LOW — `/dev/null` refused | **Closed.** M30 red; executed, returns a `NullHandler`. |

Defences from `baseline.md` re-verified intact by execution against hostile AD
input (`=cmd|'/c calc'!A1`, `<script>`, `"><img onerror=>`, `a|b\n`, ANSI,
`../../../etc/passwd` as a query name): CSV leading-quote prefix applied,
`html.escape(quote=True)` + `<` JSON hardening, Markdown `\|` + newline
escaping, `os.fdopen` atomic writes at mode `0600`, per-query CSV path sanitised
to `findings/etc_passwd.csv`, domain allowlist `^[A-Za-z0-9._-]+$` unchanged.
Nothing weakened.

## Removed capability — judged, and justified

`cli.py:91-100` now refuses any `-b` whose `@` falls outside the RFC-3986
authority (`bolt://neo4j:2024/Summer!@dc01:7687`). Executed: exit 2, message
names no part of the value. This is standards conformance (`/` in userinfo *must*
be percent-encoded), and two documented, tested, executed escape hatches exist —
`%2F` (verified end-to-end above) and `-p`/`--password-stdin`, both in the
`--help` epilog (`cli.py:148-150`). Accepting a URL-embedded credential as the
*password source* was never supported: `cli.py:416-467` is byte-identical to
master. **Justified hardening, not a regression.**

---

## Findings

### MEDIUM 1 — `main.py:324` blind-strips the `-b` token that `main.py:319` already sanitised structurally, so one report contradicts itself

`_redact_argv` calls `_mask_value` (→ `sanitize_url`, which deliberately
preserves scheme/host/port/path) at line 319, then re-runs `_strip_secrets` over
the result at line 324. `main.py:341-343` states in terms why that is wrong for
`bolt_url` and then does exactly that to `argv`. Executed, one `meta.json`,
password `dc01:7687`:

```
bolt_url: bolt://dc01:7687
argv    : ['bhqc', '-b', 'bolt://***', '-p', '***', ...]
```

`-p '://'` → `-b 'bolt***dc01:7687'`. `-p 7687` → `bolt://dc01.corp.local:***/neo4j`.
`-p bolt` → `***://dc01.corp.local:7687/neo4j`. The same failure round 4 called
HIGH 3, closed on `bolt_url` and left open on its sibling sink.
`tests/test_main.py:904` pins the invariant for `("tool_version", "started_at",
"host", "bolt_url")` and omits `argv`, which is why it passes. Fix: for
`kind == "url"` tokens, skip the second pass — the credential is already gone.

### MEDIUM 2 — `main.py:143` (`S_ISREG`) and `main.py:149` (owner) each survive deletion; the two log-file tests are covered by *other* guards

Mutations M24 and M26, applied separately: **499 passed** both times.
`tests/test_main.py:1099` plants a FIFO with **no reader**, which `O_NONBLOCK`
alone refuses with ENXIO (M44 is red, so that half is pinned);
`tests/test_main.py:1110` uses `/dev/zero`, which the **owner** check refuses.
Neither guard is independently pinned — they mutually mask.

The `S_ISREG` guard is load-bearing, proven by execution. FIFO at the log path
with a reader already attached:

```
current code:    --log-file … cannot be opened: not a regular file   (attacker captured: nothing)
S_ISREG removed: EXIT 0, and the attacker's `cat` received:
  2026-08-28 21:11:20,973 - utils.neo4j - INFO - Successfully connected to Neo4j at bolt://dc01.corp.local:7687
```

An attacker who can create a name in the log directory and hold a reader open
siphons the entire log stream. Needs a test that plants a FIFO **with** a
reader, and one that exercises the owner check independently.

### LOW 3 — `cli.py:482`: a mistyped credential option echoes the password verbatim to stderr

```
$ bhqc '--pas=2024/Summer!'
bhqc: error: ambiguous option: --pas=2024/Summer! could match --password, --password-stdin
$ bhqc -p x --passwordx '2024/Summer!'
bhqc: error: unrecognized arguments: --passwordx 2024/Summer!
```

Pre-existing (reproduced identically on `master`), and nothing is registered yet
at that point so no formatter can scrub it.

### LOW 4 — `main.py:120`: `--log-file` under any symlinked parent is refused as `Not a directory`, undocumented, no escape hatch

The refusal is correct hardening (closes round-3 HIGH 5), but the diagnostic is
factually wrong — the path *is* a directory — and neither `README.md` nor the
`--help` epilog mentions that a symlinked component is rejected.

### LOW 5 — `main.py:231` and `main.py:272` are untested; the second is load-bearing

M39 (drop `" " in token` from `_is_option_like`) and M40 (drop `if char in
_VALUE_SHORT_OPTS: break`) both leave **499 passed**. M40 is not redundant:
without the break, `-obh-report` renders as `-ob***` in `RunMeta.argv` because
the `p` of the *directory name* is read as `-p`.

### LOW 6 — `main.py:513`: nothing asserts that `main()` releases its own registrations

M23 (replace the `finally` release loop with `pass`) leaves **499 passed**.
`unregister_secret`'s refcount is well tested (M11 red) but its only call site
is not.

### LOW 7 — `main.py:359` and `main.py:184` are dead

M43 (delete `_redact_meta`'s tuple branch) and M45 (delete the empty-name
guard) both leave **499 passed**. `argv` is already fully stripped by
`main.py:324` before `_redact_meta` sees it, and `main.py:437` short-circuits on
a falsy `--log-file`. Harmless, but the classification comment at `main.py:338`
claims `argv` is protected by `_redact_meta` when in fact it is protected
upstream.

---

## Leak hunt — result

No credential reached a report file, a log file, stderr, a traceback, `argv` or
run metadata through any spelling the CLI accepts. Swept end-to-end with real
report writing (stubbed driver), greping every artefact byte-exactly: `-p`,
`-p=`, `--password`, `--password=`, `--pas`, `-qvp`, `-b`, `-b=`, `--bolt=`, `-b`
twice, `$BLOODHOUND_BOLT`, `$BLOODHOUND_PASSWORD`; passwords containing `/`
(`%2F`), `@`, `:`, `%`, `#`, `?`, spaces, tabs, newlines, non-ASCII
(`pä§ß-Sømmer`), percent-encoded forms, `***` itself, and values colliding with
the scheme, host, port, database, username and hostname; IPv6 authority; query
string and fragment; passwords in `-o` and `--log-file` paths.

Filesystem: FIFO (reader and reader-less), `/dev/zero`, `/dev/null`, hardlink,
symlinked name, symlinked parent, dangling symlink, unwritable directory,
parent-is-a-file, `~nosuchuser`, embedded NUL, trailing slash, deep new tree
(created `0700`, file `0600`) — every one exits cleanly via `SystemExit` with a
redacted message; none hangs, none traps into the generic handler.

Concurrency: `register_secret`'s refcount and the per-run handler detach both
behave correctly under two overlapping `main()` calls. One **pre-existing**
defect the branch does not extend to — `main.py:89-94` uses
`contextlib.redirect_stdout`, which mutates global `sys.stdout`; with two
overlapping runs 1393 bytes escaped `--quiet` onto the real stdout and
`sys.stdout` was left pointing at an orphaned `StringIO`. Unchanged from
`master`; not counted against this diff.

Other notes, no action implied: `utils/findings.py:159`'s comment `# host only
(no creds)` is now stale — the path is deliberately kept. `findings.csv` and
`report.md` still carry raw `\x1b[2J\x1b[H` from attacker-controlled AD fields
(only the txt reporter strips ANSI); pre-existing on `master`. `uv.lock` was
rewritten `revision = 3` → `2`; `uv sync --locked` still exits 0. Tier-2 blind
differential comparison was outside this pass's scope.

## Test-replacement audit

24 round-4 node IDs are gone. 20 are parametrisations of `/`-in-password URLs the
CLI now refuses, re-homed into the broader `_AMBIGUOUS_URLS` / `_CREDENTIAL_URLS`
matrices (a strict superset). The four substantive changes each encode
**correct** behaviour, not accommodation, and each is now pinned by a mutation:
`test_run_meta_redaction_covers_every_string_field` →
`test_every_run_meta_field_is_classified` + the collision matrix (M16 red);
`test_register_secret_masks_a_short_secret` inverted to
`…refuses_a_secret_too_short_to_replace_safely` (M8/M20 red; a 2-char password
is still removed structurally from `bolt_url`, `argv` and every report);
`test_sanitize_url_emits_only_scheme_host_and_port` → `…keeps_the_database_path`
(M42 red); `test_redact_masks_awkward_userinfo_passwords` expectations changed
from deleting the userinfo to `user:***@`, the round-4 MEDIUM 7 fix (M4 red).
`test_ci_does_not_persist_the_checkout_token` replaced by a YAML-parsing version
(M37 red).

No Critical or High finding. Every gate exits 0.

VERDICT: PASS
