# Wave L3c — `superseded`, a fifth delta bucket: merge gate

Two build rounds, three review lenses, one merge gate. Verdict **MERGE**, committed on
`wave-l3c-superseded` and fast-forwarded into local `master`. **Not pushed** — `origin/master`
stays at `31a097d`.

The change: `bhqc`'s baseline differ gains a fifth bucket, `superseded`. When a principal crosses
`queries/acl_analysis.py`'s `_BROAD_CONTROL_TARGETS = 25` threshold between two runs, its N
per-pair fingerprints are deleted and one breadth roll-up is created. By identity alone that is
indistinguishable from remediation, so the differ called every one of those live grants **fixed**.
The fix joins the two identity regimes on `(query, SID)` — `extra.source_objectid` on a pair,
`extra.objectid` on a roll-up — restricted to findings the comparison calls NEW.

Everything below marked **gate re-measured** was reproduced by this merge gate from scratch in
`/home/kali/.claude/jobs/7c0049b1/tmp/L3C/`, against the live reference forest — census verified at
**1,520 nodes / 16,663 relationships** before anything else was believed, read-only throughout (the
tool's own `CREATE (n:BhqcReadOnlyProbe)` probe is refused by the server with
`Neo.ClientError.Statement.AccessMode`).

---

## The defect predates Wave L, and it is a false remediation, not a cosmetic one

**Gate re-measured on unmodified `master` (`ade6ced`), tree stashed clean.** Two reports were
produced from the live graph, differing only in whether `DOMAIN USERS@WRAITH.CORP` had crossed the
threshold (`_BROAD_CONTROL_TARGETS` raised to 100000 for the "before" run, then restored
byte-identical to its committed blob):

| run | findings | shape |
|---|---|---|
| A ("before") | 144 | 144 individual ACL pairs |
| B ("after") | 119 | 118 pairs + 1 roll-up (`target_count = 26`) |

Both entry points on master:

| entry point | `fixed` | `fixed_withheld` | warnings |
|---|---|---|---|
| `--diff A B` (`render_diff_lines`) | **26** | n/a | **none** |
| `--baseline A` (`compute_delta`) | **26** | `False` | **`[]`** |

**Checked against the directory, not against the brief.** Every one of the 26 "fixed" grants was
re-queried against Neo4j by `(source.objectid, target.objectid, type(r))` for *every* relation named
in the finding: **26 still live, 0 genuinely gone.** Nothing had been remediated.

On the branch, both entry points report `fixed 0`, `superseded 26`, the `rollup_superseded` warning
fires, and the superseded set is **exactly** the 26 verified-live grants. The roll-up's own row
reads `new (supersedes 26 baseline finding(s))`.

> **Correction to the brief (and to five in-tree comments): the number is 26, not 24.** Every
> reproduction this gate could construct — `--only acl_analysis` and a full 24-query unfiltered run
> — yields **26**, matching the roll-up's own `target_count`. The gate could not reproduce 24 in any
> scope, so the figure was corrected in `utils/baseline.py` (×3), `README.md` and
> `tests/test_baseline.py`. The F5 test docstring's unrelated **"59 live grants"** was corrected to
> 26 the same way.

**The claim `superseded` makes is deliberately narrow.** The roll-up carries only a *sample* of its
targets — **10 of 26** in this reproduction — so "superseded" means *no longer reported
individually; nothing is known to have changed*. It does **not** assert the entries are still live.
That the gate independently confirmed all 26 *are* live is a fact about this forest, not something
the tool measured.

---

## Round 1 — one join, two normalisations

Round 1 normalised its two sides differently: the baseline side through `_text()` (`encodable()` +
a 256-char cap), the live side through a bare `str()`. **Gate re-measured** by reinstating exactly
that divergence on the round-2 tree:

| SID | `compute_delta` (`--baseline`) | `render_diff_lines` (`--diff`) |
|---|---|---|
| 257-char | `fixed 3`, `superseded 0`, **no warning** | `fixed 0`, `superseded 3` — correct |
| lone surrogate | `fixed 3`, `superseded 0`, **no warning** | `fixed 0`, `superseded 3` — correct |

The false-remediation claim is fully restored on `--baseline` while `--diff` stays correct. Round 2
routes all three call sites through one function, `_regime_key`.

**Structurally verified, not assumed:** `_regime_key` is defined once (`utils/baseline.py:477`) and
called from exactly three sites — `_identity_rows` (live findings), `_split_absent` (baseline
entries, used by *both* entry points), and `render_diff_lines` (the `--diff` index). No `_ROLLUP` /
`_PAIR` tuple is constructed anywhere else, and no site re-normalises. Both cases now pass on both
entry points.

### The consequence round 2 documented rather than hid

The cap now applies to live SIDs too, so two SIDs sharing a 256-character prefix collide.
**Gate re-measured, both paths:**

* **Benign path** — a genuine removal on SID A is reported `superseded` instead of `fixed` because
  SID B rolled up. Cost: a `fixed` entry withheld. The builder's reasoning holds.
* **Ambiguity-drop path** — when one run carries *both* a roll-up on B and a pair on A, the
  colliding key is claimed by both regimes, `_regime_index` drops it, and a **real** crossing loses
  its supersession *and* its warning: `fixed 3`, `superseded 0`, `warnings []`. The original defect,
  restored.

Both need ≥256-character objectids. **Longest objectid on the reference forest: 58 characters; 0
nodes at ≥256.** Unreachable, and disclosed rather than buried — which is why it is recorded here
rather than treated as a blocker.

### A reachability limit the brief did not name

A lone-surrogate objectid cannot round-trip a *real* baseline file at all: `dumps_strict` refuses to
emit it (`ensure_ascii=True` would produce a `\udXXX` escape that every consumer rejects), and the
loader refuses to read invalid UTF-8. The suite's lone-surrogate case is reachable only through the
test's own `json.dumps` writer. The normalisation property is still worth pinning — it is
defence in depth — but the case is not live end-to-end.

---

## F2 stays open — the argument was tested, not the conclusion

The builder left the case where the **roll-up** carries no usable SID unclosed, and argued it
measured rather than asserted. Each leg was re-derived:

**1. Reachability. Gate re-measured — and the stated number was wrong.** `objectid IS NULL` is
**1 of 1,520 nodes**, not 0. That one node is BHCE's own `:MigrationData` schema marker
(`{Major: 9, Minor: 6, Patch: 0}`), degree **0**, carrying no `:Base` label — it is not a principal
and no finding can name it. The correct claim is **0 of the 1,519 `:Base` nodes**, and **0 nodes
carrying any relationship** lack one. The substance holds; the figure was corrected in
`utils/baseline.py` and `README.md`. All 1,519 objectids are Python `str`.

**2. Over-fire. Gate re-measured, and this is the decisive leg.** A full 24-query unfiltered run
holds **408 findings**, of which **246 (60%) across 17 of 24 queries carry no identity key at all**
— `stale_accounts` 56, `weak_password_policy` 31, `adcs_control` 30, `missing_laps` 27,
`domain_admins` 26, `tier_zero_sessions` 25, `protected_users` 24, and ten more. With the gap
"closed" (`blind = True` on any keyless absence), removing **one** genuinely-remediated
`stale_accounts` finding — a textbook true `fixed`, with **no roll-up anywhere in the run** — emits:

```
! baseline_identity_keys_missing: this run rolled up a query for which the baseline
  records no object SIDs ...
```

The run rolled up nothing. **The prose is false for the case it fires on**, and its remedy
("re-baseline") is inert. That is precisely the failure the gap exists to avoid.

**3. The producer cannot supply the key** — a display-name fallback moves fingerprints with no
`FINGERPRINT_SCHEME` bump.

**Verdict: the gap should stay open.** The gate agrees, on the measurements above.

### The boundary tests, and a second shape

`test_f2_a_crossing_with_no_sid_on_either_side_is_invisible_to_the_join` is a real boundary
assertion: with the gap closed it **fails** on `assert delta.warnings == ()`, and its docstring
tells a future author to delete it if they close the gap deliberately.

The builder additionally reported a **second shape** the round-2 brief did not name — a **keyed**
baseline against a **keyless** run. **Gate confirmed:** the pairs key cleanly, so `identity_blind`
never trips (it only fires on an entry the *baseline* never keyed), the index holds no roll-up to
join to, and both entry points report `fixed 3`, `superseded 0`, `warnings []` — silent.

The docstring's operative sentence described this mechanism, but its scope framing — "a crossing
where **NEITHER** side has a usable one" — did not, since shape 2's baseline side *is* keyed. The
gate rewrote the `_AbsentSplit.identity_blind` docstring and the README to name **both** shapes as
"any crossing whose roll-up is keyless", and added
`test_f2_a_keyed_baseline_against_a_keyless_run_is_silent_too`, verified sensitive: closing shape 2
makes it fail, while the sibling test correctly does not (that mutation never reaches the
keyless-entry path).

---

## The pins, and the vacuity controls that make them evidence

Round 2 replaced four pins a reviewer proved vacuous. For each, the gate mutated the **production**
code, confirmed the **new** pin fails, then re-ran with the **old** pin restored and confirmed it
**survives**. Both halves were measured; neither alone is evidence.

| # | Production mutation | New pin | Old pin (vacuity control) | Tests failing / 5441 |
|---|---|---|---|---|
| F1 | round-1 divergent normalisation | **FAILS** (both params) | a `--diff`-only pin **SURVIVES** — `--diff` stayed correct | 2 |
| F3 | register a both-keys finding under both regimes | **FAILS** | no prior pin existed — blind | 1 |
| F4a | delete the `superseded` row from `summary.csv` | `run_delta,superseded,3,` **FAILS** | `run_delta,baseline_total,` **SURVIVES** | 1 |
| F4b | delete the entry list from `Delta.as_dict` | `"superseded": [` **FAILS** | `"superseded"` **SURVIVES** (satisfied by the `counts` sub-dict) | 2 |
| F5 | rename `SUPERSEDED_HEADING`'s **value** | literal assertion **FAILS** | pinning via the imported constant **SURVIVES on all three formats** | 1 |

**F5 is the sharpest.** Renaming the constant's value to `"Fixed since the baseline"` leaves every
constant-based token green while `--diff` renders the 26 verified-live grants under
**`Fixed since the baseline (26)`** — the exact false claim the bucket exists to prevent. Only the
new literal pin catches it.

`run_delta,baseline_total,` is emitted by `_build_delta_rows` for **any** delta run, independent of
`counts()` — master emits it too. That is what "vacuous" meant.

### Suite reconciliation

* master `ade6ced`: **5408** collected / passed.
* round 1 added 25 → **5433** (the "prior suite" the vacuity controls prove blind).
* round 2 added the 8 F-pins → **5441**, `0 skipped, 0 xfailed` (`-rsxX` reports none).
* this gate added one shape-2 boundary test → **5442**.

**Collected test-ID diff against master: 33 added, `0 removed`.** Nothing deleted, renamed, or
dropped from a parametrisation.

### Fingerprint stability, and the control that was not blind

**0 fingerprints move, four scopes**, each verified from that run's **own report**
(`meta.domain_filter_state`, `meta.domain_filter`) *before* any count was read:

| scope | state | filter | master | branch | moved |
|---|---|---|---|---|---|
| (none) | `unfiltered` | `""` | 408 | 408 | **0** |
| `GHOST.CORP` | `matched` | `GHOST.CORP` | 15 | 15 | **0** |
| `PHANTOM.CORP` | `matched` | `PHANTOM.CORP` | 288 | 288 | **0** |
| `WRAITH.CORP` | `matched` | `WRAITH.CORP` | 123 | 123 | **0** |

**Control used: a whole-basis perturbation** (`basis + "\x1fSENSITIVITY"` at the `sha256` call),
which fires in **4 of 4 scopes at 100%** — so a zero is a fact about the change, not about the
control.

The builder's warning was confirmed: the *obvious* control, perturbing only the `objectid` branch,
fires in **3 of 4** — 62 / 0 / 48 / 10. **GHOST.CORP's 15 findings contain no objectid-regime
finding at all**, so that control would have reported "0 moved" there for the wrong reason.

`queries/acl_analysis.py` and `main.py` (hence `main._exit_code_for`) are **byte-identical to
master's blobs**. `uv run make check` exits **0** (ruff, fmt-check, mypy, `mypy --strict`, xenon,
coverage 99.78% ≥ 97%).

---

## Harness faults recorded

* **ANSI-coloured pytest output parsed with `startswith("FAILED ")`** reported 13/13 SURVIVED over
  a suite failing 30 tests. Every pytest invocation in this gate used `--color=no` and asserted no
  `\x1b[` in captured stdout before any parse.
* **A scope comparison silently dropped its `-d` flag** and reported "0 moved" over four copies of
  one unscoped run. Every scoped run here asserts its own `meta.domain_filter_state` /
  `meta.domain_filter` before a count is read. This gate hit the same trap in a different dress: a
  shell-function loop produced **1 of 4** reports, caught only because the count was checked. It was
  replaced with four explicit invocations.
* **The `.pth` trap** (`_editable_impl_bloodhound_quickwin.pth` hard-codes the repo path, so a
  script-mode run from a copied tree imports the real repo): every harness asserts
  `module.__file__`. `PYTHONDONTWRITEBYTECODE=1` throughout for the `(mtime, size)` `.pyc` trap.
* **A `git checkout --` restore tripped the destructive-command gate twice.** Replaced with restore
  from a pre-mutation copy plus a `git hash-object` equality check against `HEAD`'s blob, which is
  the stronger verification anyway.

## Corrections builders made to the orchestrator's briefs

* **Round 1's "loud" int-`objectid` case was loud for the wrong reason** — the orchestrator had it
  backwards. The warning was produced by the **divergence** (the live side coerced `str(12345)`, so
  the query counted as rolled-up while the baseline entry was keyless), not by a working guard.
  **Gate re-measured, and it is worse than "accidental":** in *both* rounds the output is
  `fixed: 3`. Round 1's warning did **not** prevent the false remediation — it annotated it with
  prose stating "the baseline records no object SIDs" when the baseline recorded
  `objectid = 12345`, and prescribed a re-baseline that would reproduce the same silence. It was a
  false explanation attached to an unchanged defect. Removing it is right; see the G5 note below.
* **The second F2 shape** (keyed baseline, keyless run) was found by the builder, not the brief.
* **The three-of-four sensitivity control** was found by the builder, not the brief.
* Gate-side corrections to the brief: **26 not 24**; **1 of 1,520 nodes lacks `objectid`, so 0 of
  1,519 `:Base` nodes**, not "0 of the 1,520"; the gap's scope is "roll-up keyless", not "neither
  side keyed"; and the F5 docstring's "59 live grants" was unreproducible.

## G5 — the removed warning: the gate agrees, and adds a root cause

The round-2 builder removed the incidental int-`objectid` warning, chose symmetry over accidental
loudness, and flagged it. **The gate agrees**, on four grounds, the first measured:

1. **It never saved the operator.** `fixed: 3` in both rounds. It was not a guard.
2. **Its prose was false for the case it fired on** and its remedy inert — the same failure class
   that justifies leaving F2 open. Keeping it would contradict the principle the rest of the change
   rests on.
3. **It was asymmetric** (`--baseline` only). Two entry points disagreeing is the F1 defect itself.
4. **Reachability is `--plugins`-only**: all 1,519 graph objectids are `str`, and in-tree producers
   are `str`-typed under `mypy --strict`.

The builder's proposed proper fix — a new `BaselineEntry` field meaning "a key was present but
unusable" — is correct and necessary, because `BaselineEntry.objectid == ""` is currently ambiguous
between *absent* and *present-but-unusable*, and only the loader can tell them apart.

**The gate adds a root cause the builder did not name.** `Finding.fingerprint` and `_regime_key`
**disagree about regime membership**: for `extra={"objectid": 12345}`, `fingerprint` interpolates
the int and produces an objectid-regime hash, while `_regime_key` drops it as a non-string and calls
the finding keyless. A finding is therefore *fingerprinted* as a roll-up but *joined* as keyless.
The deeper fix is to make the two agree — but that is a `FINGERPRINT_SCHEME` bump invalidating every
committed baseline, a far larger blast radius than a `BaselineEntry` field. Deferring is right; the
disagreement is recorded here so the follow-up starts from the cause, not the symptom.
