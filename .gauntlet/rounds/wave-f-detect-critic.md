# Wave F (detection layer) — DCSync both-rights, composite edges, unread flags, domain. Verdicts.

Two builder rounds, one blind critic (**OVERALL FAIL**, then closed), orchestrator re-verification +
live gate. Merged ff-only -> master `82075fa`.

Wave F items came from the repository-wide breakthrough sweep, not the backlog. That sweep's own
honest headline: **35 agents found no 10x change** — every surviving candidate opens its justification
with "not 10x". What it produced is eight verified defects plus one missing analysis. The specs were
recovered from the artifact after a compaction and **every premise re-verified against `c3f79e7`**,
because 13 commits had landed since and two claims were already stale.

## The blocking defect: a stale baseline silently reported live findings as fixed

`utils/baseline.py:260` read `if scheme is not None and scheme != FINGERPRINT_SCHEME:`. A **schema-4**
report carries no `fingerprint_scheme` key at all, so every pre-v5 baseline passed the guard — across
a wave that deliberately changed the fingerprint basis. Measured by the orchestrator against a real
398-finding v4 baseline:

```
run against a v4 baseline exit = 0
   new=199  escalated=0  persisting=205  fixed=193
   fixed_withheld=False  warnings=[]
```

**193 still-live findings reported as FIXED**, no warning, exit 0 — while the README added in the same
wave claimed stale baselines are refused precisely so this cannot happen. `--diff` shared the hole.

The comment sitting above that guard is the part worth keeping:

> v4 wrote no `fingerprint_scheme`; v5 does. Both are comparable because the fingerprint basis did not
> change between them — that is exactly what the scheme constant exists to assert **for the next change**.

**This wave was that next change.** The comment stated the facts of the day under a promise to
revisit, the event arrived, and nothing moved — so a true comment silently became a false one. The
replacement states the *rule* and names no version, so it cannot expire the same way. That is the
durable lesson: a comment asserting current facts is a claim with an expiry date nobody is watching.

Fixed by reading an absent scheme as `bhqcFingerprint/v1`. The schema-version check stays as a
separate *shape* check, deliberately layered apart from the identity check.

## The second defect: a defence that did not defend

`test_neither_pattern_can_be_killed_by_the_arrow_pointing_the_other_way` asserted `]->(d:Domain` absent
and `]-(d:Domain` present. A **left**-pointing arrow satisfies both. Orchestrator reproduction: mutating
`CoerceToTGT` to `<-[` — verified live to be backwards, since BHCE draws it host -> Domain — passed the
named guard and **all 4294 tests**. Both directions are now asserted by name for both patterns; the same
mutation now fails with `AssertionError: CoerceToTGT: left arrow`.

## Three of the orchestrator's specs were measured wrong

This round is the clearest case yet that `[[reviewer-fixes-need-their-own-measurement]]` applies to the
orchestrator's own proposals — and having verified them myself made me *more* confident, not more right.

| My spec | What measurement showed |
|---|---|
| Fold GoldenCert into `adcs_escalation`'s alternation | **All four GoldenCert sources carry `:Tag_Tier_Zero`** (EnterpriseCA 4/4, RootCA 5/5, AIACA 6/6). Under that query's Tier-0 source guard it returns zero rows on every possible graph — dead code reading as a clean result. Builder refused; live census proved it right. |
| Gate F5 on byte-identical fingerprints | Impossible. `Finding.domain` **is** in the names fallback basis (`utils/findings.py`), and only 4 of 47 corpus findings take the objectid branch. No implementation that fills the column can leave identities unchanged. Forced `FINGERPRINT_SCHEME` -> v2. |
| A plugin bypassing the wrapper "reports 0 findings" | False — `record()` bumps `finding_count` directly. The real damage is the missing `("rows", ...)` failure. |

A fourth, smaller: my first demotion test targeted `dcsync`, which is not in `critical_queries()`, so it
changed nothing and I nearly logged a gap in a working fix.

## Live gate (orchestrator, read-only reference forest)

| check | result |
|---|---|
| full heavy run | **398 -> 404**, complete, exit 0, 30 queries |
| nothing lost | superset holds, **lost=0** — the one apparent loss is the intended medium -> high promotion |
| `dcsync` | **unchanged at 1**, now carrying `['DCSync','GetChanges','GetChangesAll']` |
| `adcs_golden_cert` / `coerce_to_tgt` | **4** and **1** — exactly the edge counts |
| F5 domain | **404/404 populated**, 0 empty, 0 `(unattributed)` |
| v4 baseline | **refused, exit 1**, no report written |
| current baseline (positive control) | 0 new / 404 persisting / 0 fixed, no warnings |
| `db_hits` | **1,712 -> 1,853 (+8%)** — the builder predicted a *decrease*; recorded as measured |
| leak sweep | **0** |

Two questions the builder could not answer offline, settled live: both composite edges do touch a
`:Domain` node at one end, and all four property spellings are correct (`trustedtoauth` drove the
promotion, `passwordnotreqd` produced 1, `sensitive` returned `True` on `GMSA_SHS8$@PHANTOM.CORP`,
`sidhistory` is true on 0 nodes hence 0 findings).

## Accepted builder overrules

- **Do not pin property spellings against a hand-written schema fixture.** A second hand-written copy
  is no more authoritative than the first and buys only the *appearance* of verification — the exact
  rubber-stamp shape a critic had already found in this wave's own round-1 tests. The test is now named
  as a pin against a recorded measurement, and the live gate is where the authority comes from.
- **`utils/tui/model.py` keeps its own `{4, 5}` set.** `--tui` compares a report against its own
  sidecar, not across a basis change. The builder pinned that reasoning so a future "consistency fix"
  cannot quietly break it.
- The `analyze()` driver-leak fix belongs in `core.BloodHoundAnalyzer.__init__`, not `api.py` — a
  caller cannot close a connection owned by a constructor that raised.

## Orchestrator re-verification (each by a *different* mutation than the builder used)

- Blocker: re-ran the **actual v4 file** that produced the 193 false fixes -> refused, exit 1, no report.
- Item 3: mutated the derivation to return a **wrong-but-plausible** `WRONG.CORP` rather than the
  builder's empty string. The renamed test caught it:
  `AssertionError: adcs_control: 'WRONG.CORP' on 'ALICE@CORP.LOCAL'`.
- Arrow guard: re-ran my own left-arrow mutation — the one that previously passed 4294 tests — and it
  now fails by name.

The builder also found and fixed a coverage regression it caused (the new scheme guard short-circuited
a structural test before it reached the entry validator) rather than letting the floor absorb it.

Final: `make check` exit 0, **4311 tests** (4129 -> 4311), coverage **99.76%**.
