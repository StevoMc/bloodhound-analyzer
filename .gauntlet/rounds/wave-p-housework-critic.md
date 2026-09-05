# Wave P — housework: the pins that did not hold

Branch `wave-p-housework` → `master`, fast-forward. Builder: Opus (two rounds). Blind critic: Opus
(did not read the builder's account or the brief). Orchestrator re-verification: 10 mutations of my
own plus an independent live gate.

**Round 1 verdict: FAIL.** Round 2 fixed every survivor. **Round 2 verdict: PASS.**

No feature. Eight items of test-strength and correctness cleanup against code already verified
correct, plus two flagged defects. 4812 tests, 99.77% coverage, `make check` exit 0.

## Why round 1 failed

The critic's framing was exactly right: *the production half was correct; the test half — which is
the entire deliverable of a wave that adds no feature — had four surviving mutations*, three of them
in pins this wave wrote or was told to sweep, and two of those advertised in their own docstrings
that they killed the mutation that survived. I independently reproduced three of the four.

| survivor | 4780 tests passed while… |
|---|---|
| **S4** | `_offline_secrets` dropped `_resolved_secrets` → `-p` and `--bolt` secrets printed verbatim again |
| **S2** | a spurious `square = owned` legend chip was restored |
| **S1** | the `--tui --fail-on-new` refusal was deleted |
| **S3** | `str(basis) in TIER0_BASIS` replaced the isinstance guard |

**S2 is the instructive one.** The pin sliced the legend with
`text.partition("graph-legend")`, but `report.css:434` declares `.graph-legend {` and is inlined
into `<style>` in `<head>` — so the slice landed in the **stylesheet**, inspecting 1414 characters
of CSS containing neither chip. An assertion over that slice held whatever the body's legend said.

**S1 was the sibling of the very defect the wave was fixing.** Round 2 stopped eyeballing: it
enumerated all **19 `parser.error` leaf clauses in `cli.py` by AST, disabled each in turn, and ran
the full suite against each**. Exactly one survivor — line 845 — and the table of all 19 is in the
builder's account. Scope stated honestly: `cli.py` `parser.error` only, not `ArgumentTypeError`
validators or `utils/*` loaders.

## What each item ended as

1. **Import closure made real.** `_imports_of` read only `ast.Import`/`ast.ImportFrom` with
   `node.level == 0`; `importlib.import_module`, `__import__` and `from . import neo4j` all reached
   `Neo4jConnection` while the suite passed. All three now caught, plus `exec`/`eval`/`builtins`
   added as **mechanisms rather than payloads** (`eval("__imp"+"ort__")` names nothing). The scan is
   line-textual, so a bare *comment* mentioning `importlib` fails it — **accepted and documented**:
   it fails closed, costs a word rename, and a comment-stripper's failure mode is a false negative.
2. **Socket pin parametrized over both export kinds.** A socket in the `triage` branch previously
   survived; the parametrization is load-bearing, verified by mutating each branch separately.
3. **The audit guard is no longer swallowable.** It writes a marker file instead of raising, so
   `try/except Exception: pass` no longer defeats it, and `os._exit` interception is caught because
   the marker is written first. One residual, adversarial-developer only: replacing `builtins.open`
   with a raiser before `socket.socket()` inside `except BaseException: pass` makes the hook itself
   raise and the marker is never written. Still strictly stronger than the raise it replaced.
4. **Refusal tests assert messages, not just exit codes.** See S1.
5. **The `redact()` docstring is now true.** `cli.ambient_password()` registers the environment-held
   credential before the offline dispatch — never resolving, prompting, or touching stdin. The leak
   is fixed on all three offline actions:
   ```
   master: --export/--diff/--tui unreadable: /tmp/.../FAKESECRET_zzz123_wave_p/missing.json
   branch: --export/--diff/--tui unreadable: /tmp/.../***/missing.json
   ```
   Two regressions the builder found by measuring rather than assuming: a **FIFO** password file
   *hangs* the process (guarded with `is_file()`), and a **non-UTF-8** one crashed it —
   `UnicodeDecodeError` is a `ValueError`, not `OSError`, so it escaped the first handler and turned
   exit 0 into an exit-1 traceback. Hostile-environment matrix all clean (FIFO, directory, symlink
   loop, non-UTF-8, empty, mode-000, 300 MB, `/dev/zero`, missing): rc=0, no hang, empty stderr,
   including under a real pty.
6. **Three smaller pins closed**, including the shared-grammar `fullmatch`→`match` widening that
   satisfied writer and loader at once.
7. **The owned marker is restored, correctly attributed.** See below.
8. **The `severity_basis` crash is fixed at all three call sites** plus `utils/reach.py`, via a
   shared `chains.reaches_tier0()`. A list-valued `severity_basis` is **ignored** — the only
   non-escalating option, and it matches the convention already at
   `utils/reporters/sarif_reporter.py:294`.

## Item 7 — a wrong conclusion, corrected

Round 1 **removed** the marker, arguing attribution was impossible. That is true of `flags` — every
relationship renderer concatenates the source's badges with the target's, so a bare `OWNED` names
neither end, and live the single OWNED-badged heavy finding is `T1_TONYMONTANA -> NOPREAUTH` with
the badge on the **target**, so the graph drew the *attacking* principal compromised.

But it was wrongly generalised from `flags` to the whole report. `meta.owned_sids` is an
authoritative, SID-keyed owned set, directly joinable to `GraphNode.objectid` — the same join as
`queries/constants.py:232`'s `coalesce(n.objectid,'') IN $owned_sids`. The marker now comes from
that intersection, decided once per node at construction like `tier0`, and **never from a badge**.
`graph.js` is byte-identical to master again.

The legend reads `square = owned (--owned-from-file)` rather than `owned` bare, because
`owned_sids` is bounded at `MAX_META_SIDS` and BloodHound's own `:Tag_Owned` marks are not
recoverable — **absence of a square is not a claim of cleanliness**, and the legend says which flag
it comes from rather than implying completeness.

## `reaches_tier0` tightened to `is True`

Raw truthiness made `{"reaches_tier0": "false"}` confer Tier-0 — the same "a malformed value
escalates" defect the wave argued against for `severity_basis`, one operand to the left.

**Behaviour-preserving, and I verified the type audit independently.** Every finding producer writes
a literal `True` (`dnsadmins_members`, `gpo_control`, `ou_control`, `tier_zero_reach`,
`unconstrained_delegation`, and the three view modules), and a heavy run carries 20 `True` / 388
absent with no other value of any type. The one `int`-valued `reaches_tier0` in the tree is
`ReachNode.reaches_tier0` (`utils/reach.py:136`), a **count** — but `ReachNode.as_dict()` feeds the
report's `reach` block, and all three consumers (`principals.py:73`, `risk.py:130`,
`chains.py:441`) read `Finding.extra`. The two never meet.

Note for a future reader: `reaches_tier0` therefore means a **bool** in `findings[].extra` and an
**int count** in `reach.nodes[]` of the same `report.json`. Pre-existing from Wave H; worth knowing
before writing a consumer.

## Live gate — my own run, both sides back-to-back

| | master | branch | byte-identical |
|---|---|---|---|
| default | **289** | **289** | ✅ `5756f10f9e2b5f36` |
| `--heavy` | **408** | **408** | ✅ `e351cc1b8e3679c8` |

All four runs exit 0. `json.dumps(findings, sort_keys=True)` identical. Credential sweep across
every artifact: **0**. The critic's independent gate agreed, and additionally confirmed SARIF,
`findings.csv` and the transcript byte-identical without normalisation.

`report.html` is the one permitted difference: heavy carries 2 non-timing hunks (node
`…-2110` / T1_TONYMONTANA `owned:true→false`, and the legend wording), default carries 1 (legend).

## Orchestrator re-verification — 10 mutations

All four round-1 survivors re-run by me and now **killed**: S4 (6 rows fail), S1 (1), S3 (1), and
S2 by three separate routes — reverting the extraction to the bare-name partition (the pin's own
self-proof now fires), removing the legend chip while the payload still marks owned, and gutting
`graph.js`'s node model while leaving the draw branch's substring intact.

Two mutations neither builder nor critic ran, both **killed**: ORing the badge back into the owned
marker (42 rows fail) and reverting `reaches_tier0` to raw truthiness (5 rows fail).

One process note on my own work: my first S2 mutation **failed to apply** — the anchor no longer
existed after round 2 rewrote the legend — and the harness reported it as SURVIVED. A mutation that
does not apply is not a passing test; it is no test. Assert the anchor.

## The read-only incident

The round-1 builder ran `CREATE (:WaveP_probe)` against the live forest expecting the read-only
boundary to refuse it. It succeeded, and the builder concluded the database was no longer
read-only and asked for that line to be struck from the Wave I ledger.

**That conclusion was false.** The boundary is a client-side `READ_ACCESS` session
(`utils/neo4j.py:377`) inside an always-rolled-back transaction; the tool's own probe is
self-deleting (`CREATE (n:BhqcReadOnlyProbe) DELETE n RETURN 0`). The builder's bare `CREATE` ran in
a **default WRITE session**, where the credential has write rights and success proves nothing.
Verified directly:

```
READ_ACCESS session write  ->  Neo.ClientError.Statement.AccessMode  (REFUSED)
post-probe node delta      ->  0
census                     ->  1520 nodes / 16663 rels, no stray labels
```

The builder self-reported first and prominently, cleaned up immediately, and retracted the claim in
round 2. No damage — but had the conclusion been taken on trust it would have written a bad
measurement into the do-not-regress baseline, which is the failure mode this project has hit before.
