# Wave L3b — a node with no `domain` property belonged to no scope: merge gate

Seven build rounds, five gates. Verdict **MERGE**, committed on `wave-l3b-sidarm` as `93e41e7` and
fast-forwarded into local `master`. **Not pushed** — `origin/master` stays at `31a097d`.

The change: `_DOMAIN_SELECTOR` gains a second arm. Master matched on the `domain` property alone,
so a node carrying none could never satisfy `-d`: **8 findings — 2 critical, 4 high, 2 info — were
visible unscoped and producible by no `-d` value at all**, on a reference forest where **27 of
1,520 nodes have no `domain` property**. The new arm matches an `objectid` SID prefix
(`S-1-5-21-<a>-<b>-<c>-`, `re.ASCII`, fixed component count so the accepted set is prefix-free),
resolved once per run by a probe using exact name equality. It closes **6 of the 8**; the 2
survivors are structural — both endpoints scoped, in different domains — proven across 14
endpoint/scope combinations.

Measured master vs branch on the live reference forest (Neo4j 4.4.42, census verified
**1,520 nodes / 16,663 relationships**, read-only throughout):

| scope | master | branch | fingerprints moved |
|---|---|---|---|
| (none) | 408 | 408 | 0 — findings byte-identical |
| `WRAITH.CORP` | 123 | 104 | |
| `PHANTOM.CORP` | 288 | 289 | |
| `GHOST.CORP` | 15 | 15 | |
| | | | **30 total, 0 rows lost in any scope** |

`-d WRAITH.CORP` drops because a wider scope merges more targets into fewer, broader roll-ups over
an identical source-principal set: master's `acl_analysis` rows are a strict **subset** of the
branch's (65 of 69), 16 sources both sides, and DOMAIN USERS' 24 individual rows fold into one
critical roll-up covering 26 targets. Per-domain criticals now **sum to the unscoped total, 31**,
where master summed 29. Cost **1.08x / 1.06x / 1.37x** dbHits.

The wave also closes two defect classes it did not set out to touch, because gating the selector
established that the wave's own containment promises were untrue and then that the defences
beneath them had never been true: credential redaction moved to the artefact boundary
(`QueryError.__post_init__`), and plugin containment made total (`_plugin_read` plus an AST sweep)
rather than enumerated.

---

## Round and gate history

**Seven build rounds, five gates.** The gates are the record; the rounds between them are not
reproduced here.

### Gate 1 — 8 findings

The selector arm itself. Prefix-freeness, the keyword-only `domain_sid_prefix`, and the
unrepresentable empty prefix all date from here.

### Gate 2 — 11 findings, including a redaction **regression the suite could not see**

One of the eleven is the finding that shaped the rest of the wave. The wave's own new SID probe
runs in `__init__`, **ahead of** the pre-existing scope probe. A credential-redaction assertion
written against `errors()[0]` — meaning "the scope probe's error" when it was written — silently
repointed to the **SID probe's** error the moment this wave added a probe in front of it. With the
assertion pointing at the wrong record, **deleting `redact()` from the scope probe left the suite
green**. The defence was pinned at HEAD and unpinned by this wave, with nothing failing.

### Gate 3 — **BLOCKED**

Three live credential leaks, **320 cleartext occurrences across 14 files**, measured with the live
credential against the reference database. This is what moved the mask from `errors()` — where
eight producer sites in `core.py` could predate it — to `QueryError.__post_init__`, the type every
reporter renders through. Final measurement after the fix: **6 report files and 21 cleartext
occurrences before, 0 after, across 836 swept artefacts.**

### Gate 4 — **all three new structural guards defeated**

Each of the round's three new guards was defeated by an ordinary refactor, **with the suite green
in every case**:

* the plugin-attribute AST pin, by moving a core-owned computation to be the first statement of a
  guard body (see lesson 1);
* the plugin-attribute sweep, by `getattr(query, <computed name>)`;
* the logging sweep, by `logging.getLogger(__name__).error(..., exc)`.

The first was repaired. The other two are enumeration failures that **remain**, recorded as
residuals with their measurements rather than papered over — every test name and docstring that
claimed a totality no AST rule has was rewritten to say what it actually measures.

### Gate 5 — 0 must-fix, "merge it" — and one more defect found in parallel

The gate returned no must-fix items. A **parallel agent** working the same tree found that the
connection layer's masking was **entirely unpinned**: rewriting both handlers in `utils/neo4j.py`
to `code = str(e.code)` — still a bound local, so both AST sweeps continued to report **0
offenders** — left **5531 passed, exit 0**. The AST guard certified the shape and never the
masking. Two behavioural pins in `tests/test_neo4j_connection.py` now fail on exactly that mutant
with all 5531 siblings still passing. A seventh build round added those, closed a driver leak the
wave had itself introduced (binding `code` before `driver.close()`), and moved both
`logger.exception` sites onto a pre-redacted traceback.

---

## The lessons

These are the point of this ledger.

1. **A pin can certify the SHAPE and not the PROPERTY.** The plugin-attribute AST pin walked
   `guard.body[0]` and *assumed* that node was the plugin call. Moving a core-owned computation in
   as the guard's first statement made the pin inspect the wrong node — and **pass** — while 28
   shipped detections were blamed for core's own `KeyError`. The same failure mode appeared
   independently at gate 5 on `utils/neo4j.py`'s `code`. **Prove a pin FAILS on the real defect.
   Proving it exists, or that it passes on the good tree, establishes nothing.**

2. **A test that asserts by INDEX silently repoints.** `errors()[0]` meant the scope probe when it
   was written. This wave added a probe in `__init__` ahead of it, and the assertion moved to the
   SID probe without a word. A credential defence that was **pinned at HEAD became unpinned**, and
   deleting `redact()` from the scope probe kept the suite green. Assert on identity — the query
   name, the kind — never on ordinal position in a list another change can prepend to.

3. **An exact-match on a Neo4j plan operator reads 0.** This server appends the database name to
   **every** operator: the 27 distinct `operatorType` strings a full sweep returns are
   `AllNodesScan@neo4j`, `Filter@neo4j`, `NodeByLabelScan@neo4j` … and **not one is bare**. So
   `ops.count('AllNodesScan')` reads **0** on a plan tree containing four of them. **Three agents
   produced this false zero in this wave**, and it is the **third occurrence in this engagement**.
   Count on `op.split('@')[0]`. The corrected figure: **4 AllNodesScan per scoped run and 6
   unscoped, in BOTH trees** — scoping removes two full-graph scans and the arm adds none, which is
   the claim the false zero was reaching for anyway.

4. **A structural guard that only refuses the attack it was written against is enumeration, not
   containment.** Both new sweeps fell to one line each: the plugin-attribute sweep to
   `getattr(query, <computed name>)`, the logging sweep to
   `logging.getLogger(__name__).error(..., exc)`. Both were measured, both survive, and both are
   now documented as controls over the routes they can *see*.

5. **Moving a mask from production time to CONSTRUCTION time moves it relative to the secret's
   lifetime.** Masking in `QueryError.__post_init__` is strictly better placed than masking in
   `errors()` — except that `api.analyze` **released the registered secret before building the
   report the mask protects**. A mask that runs earlier needs the secret to still be registered
   earlier. Now pinned.

6. **`any()` short-circuits.** A containment read inside a short-circuited generator is never
   reached, and — this is the part that made it invisible — **the AST sweep cannot see it, because
   the read IS inside the guard**. Effect: a plugin's fault vanished whenever an earlier query
   truncated, so `-n 1` gave **exit 0 and a clean report** where no flag gave **exit 3**. A
   false-clean shape, now pinned.

7. **A DISHONEST MUTANT reads as KILLED and proves nothing.** A mutation that removes an import
   raises `NameError` — the suite goes red for a reason that has nothing to do with the pin under
   test, and the mutant is scored as killed. **Confirm the sibling tests still pass under every
   mutant**; a mutant that reddens the whole suite has measured nothing.

8. **zsh does not word-split an unquoted `"$VAR"`.** A quoted variable holding several pytest node
   IDs arrives as one argument; pytest exited **4 (usage error)** and **seven mutants read as
   KILLED**. A non-zero exit is not a killed mutant — check the exit code's meaning, not just its
   sign. (Companion rule, applied throughout this gate: capture the true exit code into a variable;
   zsh has no `PIPESTATUS`, so a piped command's status is the pipe's.)

---

## Residuals

Recorded in `.gauntlet/memory/baseline.md` under *Wave L3b, containment round* and *Wave L3b, final
round*, with the measurement that produced each. Not repeated here. In summary:

* **Two AST sweeps that cannot see** `getattr(query, <computed name>)` or
  `logging.getLogger(__name__).error(..., exc)` — lesson 4, measured both statically and live.
* **A fifth `kind` site in `queries/base.py`** that degrades a diagnosis without losing the report.
* **`_kind` catches `Exception`, not `BaseException`** — inside the plugin trust model
  `docs/plugins.md` already states.
* **A sweep false-positive on `logger.debug` in `core.py`** — a false BLOCK, not a false pass.
* **`QueryError.query` stays unmasked deliberately**: masking it rewrites the `laps`,
  `missing_laps` and `sync_laps_password` registry names to `***`, which reporters join on.
* **The read-only probe's ACCEPT arm renders `str(e.code)` eagerly** — unreachable through the
  installed driver, recorded not fixed.
* **The dbHits totals are stamped with a server lifetime, not just a commit.** Sub-1% movement
  across a container restart is environmental; the baseline gives the two measured causes and the
  one refuted hypothesis.
* **The `gpo_control` improvement (0.72x / 0.81x / 0.72x) has no established mechanism** and none is
  claimed. The first explanation offered was refuted by `ou_control.py:56`, which builds the
  identical alternation from the same constant and did not move.

## Suite and gates

* **5442 -> 5537 tests**, coverage **99.78% -> 99.79%** against a 97% floor.
* `uv run make check` **exit 0** — ruff, format check, mypy, `mypy --strict` on the prod surface,
  xenon rank-C, pytest with coverage. Re-run on merged `master`: exit 0, 5537 passed.
* 20 files changed, 3,561 insertions, 131 deletions; one new file,
  `tests/test_credential_boundary.py`.
