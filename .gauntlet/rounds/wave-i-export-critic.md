# Wave I — owned / triage export (`--export`)

Branch `wave-i-export` → `master`, fast-forward. Builder: Opus. Blind critic: Opus (did not read
the builder's account or the brief). Orchestrator re-verification: 8 mutations of my own.

**Verdict: PASS on function, with an unusually weak pin set — see "Open gaps" below.**
No functional defect was found in the shipped code by anyone. Every survivor is a test-strength
defect, and two of them hollow out the pin for this wave's *defining* property.

## What shipped

`--export KIND REPORT` (KIND ∈ `owned`, `triage`) — a third offline action, dispatched at
`main.py:806` beside `_run_diff`/`_run_tui`, **before credential resolution and before any
connection**. Writes lines to stdout; the operator redirects.

```
bhqc --export owned  report.json > owned.txt   # -> --owned-from-file
bhqc --export triage report.json > supp.txt    # -> --suppress
```

- New `utils/export.py` (212 lines), `tests/test_export.py` (702 lines, 59 tests).
- `utils/overrides.py`: `is_sid()` extracted from `load_sid_list`'s inline line check so the
  writer is the loader's **inverse by construction**, not by a second reading of the grammar.
- `cli.py`: `--export` flag, `_validate_export_flags`, and `_is_offline_action` replacing the
  inline four-way condition in `parse_args` — one list of "which actions skip the password".

## The design decision, and the live evidence behind it

The brief asked for the graph's `:Tag_Owned` set to be exported. **A report cannot carry it.**
Every relationship renderer concatenates the source's badges with the target's
(`formatting.py:512`, `acl_analysis.py:558,633`, `adcs.py:404`), so a bare `OWNED` names neither
end. The builder built the badge-derived exporter, ran it against the live heavy report, and it
emitted `T1_TONYMONTANA` — the **attacking** principal — as owned, because the badge on
`T1_TONYMONTANA -> NOPREAUTH` belongs to the target. That code was deleted.

Critic's correction to the builder's phrasing, which is worth keeping precise: reports *do* carry
SIDs (131/408 heavy findings have `extra.source_objectid`, 167 have `extra.target_objectid`,
including that OWNED row). The accurate statement is **the badge does not say which end it names**,
not "the SID is not there".

`--export owned` therefore carries the SIDs the run was *given* with `--owned-from-file`, and says
so in three of the five lines of its own header.

## Live gate — both sides run back-to-back

| run | findings | exit | fingerprint sha256 (first 16) |
|---|---|---|---|
| master default | 289 | 0 | `f35dc1a22120101d` |
| branch default | 289 | 0 | `f35dc1a22120101d` |
| master `--heavy` | 408 | 0 | `3b4ac4a3aad39d11` |
| branch `--heavy` | 408 | 0 | `3b4ac4a3aad39d11` |

`json.dumps(findings, sort_keys=True)` byte-identical on both pairs. `meta` differs only in
`argv`, `started_at`, `duration_seconds`. Read-only probe still refuses its own write
(`Neo.ClientError.Statement.AccessMode`); node count 1520 before and after a write attempt.
**Credential sweep: 0 occurrences across 238 artifacts.**

Round trips, live: `owned` — 4-line input (one duplicate, one trailing comment) → dedupe to 3 →
export → `--owned-from-file` → findings byte-identical. `triage` — seeded sidecar → export emits
exactly the 2 non-reviewed → `--suppress` accepts live (`listed: 2, suppressed: 2`).
`--export` with **no credential at all**: exit 0, correct output, no prompt, empty stderr.

`is_sid` extraction proved behaviour-preserving by differential fuzz of master's `load_sid_list`
against the branch's over **8,037 inputs**: 0 divergences in accepted tuples *and* in exception
type and message.

## Mutation tally

| source | applied | killed | survived |
|---|---|---|---|
| builder | 24 | 24 | 0 |
| blind critic | 42 | 30 | **12** |
| orchestrator (independent) | 8 | 6 | 2 (one equivalent, one confirming S1) |

## Open gaps — the pins, not the code

**The wave's defining property ("no export path reaches a connection") is under-pinned.**

- **S1 — the import closure is not a closure.** `_imports_of` reads only `ast.Import` /
  `ast.ImportFrom` with `not node.level`. `importlib.import_module("utils.neo4j")` in
  `_owned_lines` **passes all 4713 tests**. So does `from . import neo4j` (relative imports have
  `node.level != 0` and are skipped whole). Independently confirmed by the orchestrator with a
  third vector: `__import__("utils.neo4j")` also survives.
  Lazy *absolute* imports and re-exports **are** caught correctly.
- **S2 — the runtime audit-hook pin drives only one kind.**
  `test_the_export_action_opens_no_socket` runs only `--export owned`. A
  `socket.create_connection(("127.0.0.1", 7687))` inside the `triage` branch survives. With S1,
  the triage path has *no* enforcement of this property, static or runtime.
- **S3 — the audit hook raises, and a raise is catchable.** The same connection wrapped in
  `try/except Exception: pass` survives; unwrapped it is killed. Connection code handles its own
  errors, which is exactly the case the guard must catch. A hook that writes a marker file (or
  `os._exit`) instead of raising closes S2 and S3 together.

Other survivors: `--fail-on-new` refusal unpinned (both parametrized inputs exit 64 for *other*
reasons and the test asserts only the code, never the message); a `str()`-coercion pin that no JSON
scalar can distinguish; `_SID_RE.fullmatch` → `.match` inside the shared `is_sid` (writer and
loader agree and both are wrong — the literal-value half of that test did kill the `re.ASCII` and
length-bound widenings, so the design works, it just has no `match` case); `EXPORT_KINDS` and
`export_lines`' branches free to drift (adding `"tier0"` passes CLI validation and dies at exit 1).

## Confirmed real, pre-existing, newly mis-documented

`_run_export`'s docstring says `redact()` scrubs the credential out of the message. **It does not,
at that point.** `--export` returns before `register_secret` is ever called, so `redact`'s
registered-secret half is empty; only the `scheme://user:pw@` half works. Measured with a fake
secret:

```
BLOODHOUND_PASSWORD=FAKESECRET_zzz123 bhqc --export owned /tmp/FAKESECRET_zzz123/missing.json
  -> --export unreadable: /tmp/FAKESECRET_zzz123/missing.json (No such file or directory)
```

`--diff` and `--tui` do the identical thing on master, so this is an **inherited pattern, not a
regression** — but it is newly *asserted* in new code, and the assertion is false.

## Honest scope of the feature

- **`--export triage` is the feature.** It is the only headless route to the suppression file:
  `--tui` refuses a non-interactive session, so CI had no door to it before.
- **`--export owned` is near-vacuous, and candid about it.** With no `--owned-from-file` it emits
  five `#` lines and zero SIDs; with one, it echoes back the operator's own file. It cannot carry
  the 5 real `:Tag_Owned` marks and refuses outright above `MAX_META_SIDS`. Its genuine use is
  recovering a lost input file from a report. The header says so; the `--help` text reads more
  capable than the behaviour.

## Flagged, not fixed

`utils/graph.py:149 _owned_by_fingerprint` has the same owned-attribution defect: it reads
`OWNED in f.flags` and attributes it to the finding's **source**, drawing `T1_TONYMONTANA` as owned
in the HTML attack graph on the live heavy report. Reporting-only — no gate, no fingerprint, no
exit code. Untouched under the surgical-changes rule.

`--fail-on` alongside `--export` is silently ignored (exit 0, no warning) while `-r/-o/-oA`,
`--baseline`, `--suppress` and `--fail-on-new` are all refused. Same on `--diff`/`--tui`.

Two pytest processes wedged on `test_the_report_is_read_through_the_bounded_reader_not_a_bare_open`
(FIFO + blocking `open`, no pytest timeout) predate this round — that mutation **hangs** rather
than failing, which is a CI hang, not a red test.
