# Wave 0 · Round 2 · Agent 1 verdict: CHANGES REQUIRED

All gates green (246 passed, 71.41% vs floor 71). But two HIGH credential leaks
remain — one of them **introduced by round 2 itself**.

## Root cause — stop enumerating argparse spellings

Round 1 redacted by matching `("-p", "--password")`. The critic broke it with `-pX`.
Round 2 hand-enumerated nine spellings. The critic broke it with `-b=URL`.

**Enumerating the ways argparse can spell an option is a losing strategy.** Redact
by **value**, not by position: after parsing, take the resolved secret values
(`args.password`, and the userinfo password parsed out of `args.bolt`) and remove
every occurrence of those substrings from every argv token. A token is only safe
once it provably contains no known secret value. Keep a positional pass only as a
belt-and-braces second layer for a secret that failed to resolve.

Cross-check the result against the **real `argparse` parser** in a test rather
than a hand-written list of spellings.

---

## HIGH 1 — `main.py:152-159` — `-b=URL` and `-vb=URL` leak into report files
The short-option branch computes `attached = token[index + 1 :]`, which **keeps a
leading `=`**. argparse accepts `-b=URL` (`_parse_optional` splits on `=` for
registered short options), but `sanitize_url("=bolt://…")` cannot parse it and
returns it verbatim.

Verified by the critic:
```
token '-b=bolt://neo4j:UrlPassw0rd@10.0.0.1:7687'
  args.bolt          : bolt://neo4j:UrlPassw0rd@10.0.0.1:7687   <- argparse accepts
  RunMeta.argv       : ('bhqc', '-b=bolt://neo4j:UrlPassw0rd@10.0.0.1:7687', '-p', '***')
  FILES WITH PASSWORD: rep.json, rep.html, rep-meta.json
```
`-vb=URL` leaks identically. `-p=SECRET` is untested. The docstring at
`main.py:168-170` claiming "all four spellings argparse accepts" is wrong.

## HIGH 2 — `cli.py:79-85` — the NEW port validator prints `user:password@` to stderr
`urlsplit` raises `ValueError` from more than the port property.
`urllib.parse._checknetloc` raises
`ValueError("netloc '<full netloc>' contains invalid characters under NFKC
normalization")` — the message embeds the **entire netloc, userinfo included**.
`cli.py:85` re-raises it as `ArgumentTypeError`; argparse prints it to stderr.

```
$ bhqc -b 'bolt://neo4j:P℀W0rd@10.0.0.1:7687'
bhqc: error: argument -b/--bolt: invalid port: netloc 'neo4j:P℀W0rd@10.0.0.1:7687'
      contains invalid characters under NFKC normalization
```
The comment at `cli.py:84` — "CPython quotes only the port substring, so no
userinfo can leak" — is factually false. **This path did not exist on `master`.**
Never interpolate a caught `ValueError`'s message into user-facing output here;
emit your own message naming only the port.

## MEDIUM 3 — `utils/redaction.py:27` — `_USERINFO_RE` fails on `@` or `/` in the password
`[^/@\s]*@` cannot span either character:

| input | `redact()` output |
| --- | --- |
| `bolt://neo4j:pa@ss@dc01:7687` | `bolt://ss@dc01:7687` — leaks `ss` |
| `bolt://neo4j:pa/ss@dc01:7687` | **unchanged** — full password survives |

`redact()` is the only defence for a URL-embedded credential, since `main.py:240`
registers `args.password` alone and never the userinfo password. `sanitize_url`
handles `@` correctly; the regex does not. **Also register the userinfo password
as a secret.**

## MEDIUM 4 — `main.py:98` — `--log-file` hardening is bypassable two ways
`os.open(..., 0o600)` applies the mode **only at creation**, and the flags omit
`O_NOFOLLOW` and `O_EXCL`. Verified: a pre-existing `0644` log file stays `0644`;
a symlink planted at the log path **is followed** and records append to its
target. `utils/reporters/writer.py:45` already rejects symlinks for the output
directory — make the log path consistent with that.

## MEDIUM 5 — `tests/test_main.py:418` — the permission test is a tautology
`test_attach_log_file_keeps_mode_on_an_existing_file` calls `_attach_log_file` to
*create* the file (making it `0600`), then re-attaches and asserts `0600`. It
proves `0600 → 0600`. The real failure mode is `0644 → 0644`, never exercised.

## MEDIUM 6 — `tests/test_cli.py:189` — tests the one safe error path
`test_bolt_url_port_error_does_not_echo_credentials` uses `:99999` → `Port out of
range 0-65535`, a message that never contained the netloc. The three reachable
`ValueError` shapes are `Port out of range` (safe), `Port could not be cast`
(safe), and the NFKC netloc message (**leaks**). The test asserts against the two
that could never fail.

## MEDIUM 7 — `tests/test_main.py:157,176` — the matrix omits exactly what leaks
Covers `-p X`, `-pX`, `--password X`, `--password=X`, `-qvpX`, `-b URL`, `-bURL`,
`--bolt URL`, `--bolt=URL`. Missing: `-b=URL`, `-vb=URL`, `-p=SECRET`. No
`redact()` test uses a password containing `@` or `/`
(`tests/test_redaction.py:77` uses one alphanumeric secret throughout).

## LOW
- `utils/redaction.py:67` — `f"{host}:{port}" if port else host` drops port `0`
  (`bolt://h:0` → `bolt://h`) and yields `bolt:` for `bolt://`.
- `utils/redaction.py:29` — `_SECRETS` is a process-global `set` mutated without a
  lock and iterated in `redact()`; `FindingSink` uses a `Lock`, so concurrency is
  anticipated in this codebase. Concurrent registration raises `RuntimeError: Set
  changed size during iteration`. `main()` never calls `clear_secrets()`. A 1–2
  character password mangles every log line via blind `str.replace` — enforce a
  minimum length before registering.
- `.github/workflows/ci.yml:33` — `uv sync` without `--locked`/`--frozen`: a
  drifted `uv.lock` is silently regenerated instead of failing the gate.
- `.github/workflows/ci.yml:4` — `on: push` has no branch filter, so every PR
  branch push runs the job twice despite the `concurrency` group.
- `tests/test_base_query.py` — `test_format_results_default_is_noop` dropped its
  `assert … is None` assertions for a stdout check. Restore both; keep the stdout
  check too.

---

## Verified clean — do not redo
- Regression tests genuinely bite: reverting `utils/neo4j.py` to `master` in a
  scratch tree → 7 failed / 9 passed, exit 1, secret visible in captured log.
- No smuggled logic change: `git diff -w` reduces every hunk in `queries/`,
  `utils/formatting.py`, `utils/findings.py`, `core.py` and all five reporters to
  pure `ruff format` reflow.
- All seven existing defences intact.
- `_bolt_url` did not break valid input: default port, no port, `bolt://[::1]:7687`,
  `bolt://[fe80::1%25eth0]:7687`, dashed hostnames, `bolt+s://`, `neo4j+ssc://`,
  path suffixes, ports 0 and 65535 all accepted.
- CI pins are real: `checkout@11d5960…` = `v4.4.0`, `setup-uv@d4b2f3b…` = `v5.4.2`.
- py2neo does not leak: `repr(ConnectionProfile(...))` strips userinfo.
- No log record is emitted between parse and `register_secret` on any path.
- Coverage floor bites (`--cov-fail-under=72` → exit 1); 109 → 246 tests, none
  deleted, skipped or xfailed.
