# Wave 0 · Round 3 · Agent 1 verdict: CHANGES REQUIRED

All gates green (331 passed, 72.27% vs floor 72, `uv sync --locked` 0). Every
finding is a functional defect, not a gate failure.

**The spelling layer is now sound** — the critic generated every argparse
spelling (`-p`, `-pX`, `-p=X`, `--password`, `--password=X`, all unambiguous long
prefixes, `-vp`, `-vpX`, `-vp=X`, `-Hqp`, `-fvHpX`, `-lp=X`, and the `-b`/`--bolt`
equivalents) and found **no leak** in `meta.argv`. Do not re-litigate that.

---

## CRITICAL 1 — `main.py:251` — `RunMeta.bolt_url` is the sink the by-value layer never touches
`_redact_argv` applies `_strip_secrets` at `main.py:234`;
`bolt_url=_sanitize_bolt_url(args.bolt)` does not. With
`-b bolt://neo4j:2024/Summer!@dc01:7687 -p '2024/Summer!'`, `_resolved_secrets(args)`
returns `['2024/Summer!']`, `meta.argv` is clean, and `meta.bolt_url` still holds
the full credential. **The redactor knows the exact secret and emits it anyway.**
Round 3 fixed `argv` and left the sibling field on the same dataclass unprotected.

**Fix:** run `_strip_secrets` over `bolt_url` too — and over every other string
field on `RunMeta`. Better: apply redaction once, centrally, at `RunMeta`
construction, so no future field can be added unprotected.

## CRITICAL 2 — `utils/redaction.py:37` + `main.py:251` — third break, end-to-end, five of five formats
The `(?!\d+/)` guard in `_BOLT_USERINFO_RE` makes the `/`-sweep skip any password
whose leading segment is digits followed by `/`. `sanitize_url` also misses it
because `urlsplit` reads `neo4j:2024` as host:port, and `cli._bolt_url` **accepts**
it (port 2024 is valid). Ran the real writer with
`-b bolt://neo4j:2024/Summer!@dc01.corp.local:7687 -p cliPassword -r all`:

- `report.txt:13` → `Bolt URL  bolt://neo4j:2024/Summer!@dc01.corp.local:7687`
- `report.md:15` → `| Bolt URL | bolt://neo4j:2024/Summer!@… |`
- `report.html` → `<dd class='mono'>` **and** the embedded `#bha-data` JSON
- `report.json:9`, `:17` and `meta.json:9`, `:17`
- `redact("connecting to <url>")` returns the string unchanged
- `userinfo_password(url)` returns `''`, so it is never even registered

`2024/Summer!` is an ordinary AD password. **Stop parsing the URL to find the
credential.** Resolve it from the parsed args and strip by value everywhere.

## HIGH 3 — `main.py:106-110` — `--log-file` at a FIFO hangs the process forever
`os.open(..., O_APPEND|O_CREAT|O_WRONLY|O_NOFOLLOW)` has no `O_NONBLOCK` and no
`stat.S_ISREG` check. `O_WRONLY` on a FIFO blocks until a reader appears.
Verified: `timeout 5` killed it, exit 124. A pre-planted FIFO at a predictable log
path is an unauthenticated local DoS. Add `O_NONBLOCK` for the open and an
`S_ISREG` check on the resulting fd.

## HIGH 4 — `main.py:105-116` — `O_NOFOLLOW` does not stop hardlinks; `fchmod` then attacks an arbitrary file
Verified: with `app.log` hardlinked to a `0644` file, `_attach_log_file` opened it,
appended log records to the victim's content, and changed its mode `644 → 600`.
The docstring at `main.py:97-99` claims symlink protection; a hardlink in the same
directory bypasses it completely — log-content disclosure into an attacker-readable
inode plus silent permission mutation of any file the user owns. Check `st_nlink`
on the opened fd, and do not `fchmod` a file you did not create.

## HIGH 5 — `main.py:124-125` — the parent-only resolve is the hole, not the fix
The comment says resolving the whole path "would silently follow a symlink planted
at the log name"; `expanded.parent.resolve()` silently follows a symlink planted at
the *directory*, which is the more common plant. Verified: with `shared -> victim_home`,
`_attach_log_file("shared/sub/app.log")` created `victim_home/sub/` and wrote the
log inside it. There is also a TOCTOU window between the `resolve()` at line 124
and the `os.open()` at line 106 — nothing re-validates the resolved parent at open.

## MEDIUM 6 — `main.py:121,125` sit outside the `try` at `main.py:126-129`
Verified escapes: `--log-file <existing-file>/app.log` raises an uncaught
`FileExistsError`; `--log-file '~nosuchuser/app.log'` raises `RuntimeError: Could
not determine home directory` — not an `OSError` at all. Both bypass the intended
clean `SystemExit` and land in `except Exception` at `main.py:362`, logging a full
traceback and returning a generic exit 1.

## MEDIUM 7 — `main.py:372` — `clear_secrets()` in `finally` wipes process-global state
`_SECRETS` at `utils/redaction.py:45` is module-global with no per-run scope or
refcount. `main()` is importable; two overlapping calls, or any background thread
still emitting records, lose redaction the moment the first run exits. The lock
makes the set thread-safe but does nothing about ownership.

## MEDIUM 8 — `utils/redaction.py:35-39` — the `/`-sweep corrupts legitimate URLs
`redact("bolt://[::1]:7687/neo4j@thing")` returns `"bolt://thing"` — host, port and
database destroyed. An operator reading a log sees a URL that was never used.
Silent data loss in the exact artefact used for incident triage.

## MEDIUM 9 — `utils/redaction.py:43,51` — `_MIN_SECRET_LEN = 3` applied asymmetrically
A 1–2 char password is never registered, so `redact()` never masks it in logs or
tracebacks, while `_resolved_secrets` (`main.py:205-211`) has no minimum and *does*
strip it from argv. The comment's justification — "the userinfo sweep above still
covers such a password inside a URL" — is false for a password supplied via `-p`,
`--password-stdin`, `$BLOODHOUND_PASSWORD` or the prompt.

## MEDIUM 10 — `.github/workflows/ci.yml:5-8` — the gate never runs where work happens
`AGENTS.md` forbids committing to `master` and states there is no PR automation and
no GitHub CLI. `push: branches: [master]` plus `pull_request:` therefore yields
**zero** CI runs for `chore/gauntlet-wave0-gate` and every future `fix/…`, `test/…`,
`chore/…` branch. The stated rationale (avoiding double runs) solves a problem this
repo does not have and creates one it does.

## LOW
- `main.py:159` — `sanitize_url` returning `""` emits `['-b', '']`, indistinguishable
  from a user-supplied empty argument. Misleading, not dangerous.
- `main.py:64` — new `# pragma: no cover` on `_TeeStdout.isatty`; `AGENTS.md`
  discourages it and the branch is trivially testable.
- `utils/redaction.py:81-85` — `userinfo_password` uses anchored `pattern.match`
  while `redact` uses unanchored `.sub`; any leading prefix defeats resolution. It
  is public in `__all__` with no guard.
- `.github/workflows/ci.yml:26` — no `persist-credentials: false` on
  `actions/checkout`; the token is written into `.git/config` for the whole job.
- `utils/reporters/txt_reporter.py:38` — `_meta_block` writes `m.bolt_url` with no
  `strip_ansi`, though `strip_ansi` exists at line 14 and is applied to the
  transcript at line 85. Pre-existing, but this diff touched the file and added no
  regression test for a threat the bar names explicitly.

## Missing / inadequate tests
- `tests/test_main.py:478` — the end-to-end "no credential in any report" test uses
  `_URL_SECRET = "Url-P@ssw0rd"`, which contains no `/`. The entire `/`-in-password
  class is unexercised end-to-end. **One parametrisation with `2024/Summer!` fails today.**
- `tests/test_main.py:384` — asserts four hand-picked URLs. Nothing asserts the
  invariant that matters: for every `-b` value `cli._bolt_url` accepts,
  `RunMeta.bolt_url` contains none of `_resolved_secrets(args)`.
- `tests/test_main.py:613-651` — `_attach_log_file` coverage stops at symlink,
  dangling symlink and `fchmod` failure. No FIFO, device node, hardlink, symlinked
  parent, `mkdir` failure, or `~unknownuser`. Every one is a live defect proven above.
- `tests/test_redaction.py:98` — no `\d+/`-prefixed password, so the `(?!\d+/)`
  lookahead has no negative test at all.
- `utils/redaction.py:56` — `clear_secrets()` tested only single-threaded.
- No test asserts the coverage floor bites (`--cov-fail-under=73` → exit 1, verified
  manually).

---

## Verified clean — do not redo
- Every argparse spelling of `-p`/`--password`/`-b`/`--bolt`: no leak in `meta.argv`.
- `cli.py` port validation accepts every legitimate form (no port, `:0`, `:65535`,
  `bolt+s://`, `neo4j+ssc://`, `[::1]`, `[fe80::1%25eth0]`, path suffix,
  query/fragment, uppercase scheme, trailing bare `:`) and rejects `:65536`. Its
  fixed message leaks nothing.
- No test removed: `master`'s 109 node IDs are a strict subset of the branch's 196;
  no `skip`/`xfail` anywhere.
- All seven existing defences intact and unmodified (formatting-only diffs).
- Coverage ratchet real and effectively saturated: 0.27 pp ≈ 5 statements headroom.
- Repo untouched by the review; all experiments ran from `/tmp/bhqc-rev`.
