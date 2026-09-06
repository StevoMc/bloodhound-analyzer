# Wave L2a — `adcs_escalation` domain attribution: merge gate

Two build rounds, three reviews, one merge gate. Verdict **MERGE**, committed on
`wave-l2a-domain` and fast-forwarded into local `master`. **Not pushed** — `origin/master` stays at
`31a097d`.

The defect: `adcs_escalation` filed a CRITICAL finding under `domain='CORP'`, a domain no forest
holds.

Everything below marked **gate re-measured** was reproduced by the merge gate from scratch, in
copies under `/home/kali/.claude/jobs/7c0049b1/tmp/l2agate/`, against the live reference forest
(census verified at 1,520 nodes / 16,663 relationships before anything else was believed).

---

## The defect and its measured cause

The cause is the **target's name**, not the source's.

`BaseQuery._attribute_domain` tries `source` then `target`, applying `_domain_from_principal` to
each. The live source is `(PHANTOM.CORP) S-1-5-21-2697957641-2271029196-387917394-2213`:

* no `@`, so the `SAMACCOUNTNAME@DOMAIN.FQDN` arm does not fire;
* it has a `.`, so the `HOST.DOMAIN.FQDN` arm splits at the FIRST dot and proposes
  `CORP) S-1-5-21-2697957641-2271029196-387917394-2213`;
* that fails `DOMAIN_FILTER_RE.fullmatch`, so the function returns `""`.

The source deriving nothing is what hands the question to the **target arm** — and that arm applies
the same *name* parser to the target `:Domain` node's **name**, `PHANTOM.CORP`. First-dot again, and
the answer is **`CORP`**. Right for a computer FQDN, wrong for the domain itself.

## The fix

A 13th RETURN column `u.domain`, the distinct non-empty target domains accumulated in a **set**, and

```python
domain=_domain_from_principal(g_name) or acc.target_domain or None
```

Source-first is preserved; the target's own **property** is consulted only where the source name
derives nothing; `None` — never `""` — hands the question back to the shared derivation rather than
stamping `UNATTRIBUTED_DOMAIN` over what the column used to say.

---

## Round 1 FAILED: it reordered the chain instead of repairing one arm

Round 1 resolved `domain=acc.target_domain or None` — target property **first**. That is a
regression, and the production scope cannot see it.

**Gate re-measured**, `_TIER0_SOURCE` lifted so the cross-domain rows are reachable (30 findings):

| source | master | round 1 | round 2 |
|---|---|---|---|
| `(PHANTOM.CORP) S-1-5-21-…-2213` | `CORP` | **`PHANTOM.CORP`** (repair) | **`PHANTOM.CORP`** (repair) |
| `ADMINISTRATORS@GHOST.CORP` | `GHOST.CORP` | `PHANTOM.CORP` (**regression**) | `GHOST.CORP` |
| `DOMAIN ADMINS@GHOST.CORP` | `GHOST.CORP` | `PHANTOM.CORP` (**regression**) | `GHOST.CORP` |
| domain values changed vs master | — | **3** | **1** |

Both are `GHOST.CORP` principals holding an ESC edge into `PHANTOM.CORP`. Round 1 refiled them under
the domain they escalate **into** — the victim — when the finding is about the principal an operator
has to go and change. Round 2 changes exactly the one value that was wrong.

**The production filter hides this.** At production scope both rounds are indistinguishable: 12
findings, exactly 1 domain value changed, 0 fingerprints moved, every other field byte-identical to
master. The two principals that expose the reordering are Tier-0 sources removed server-side by
`AND NOT ({_TIER0_SOURCE})`. A live gate run at production scope scores the regression and the fix
the same.

---

## G1 — the red-green proof, re-run by the gate

The central pin is that the **de-duplication** is load-bearing.

Round 1's tree had to be reconstructed; the work was uncommitted and there is no stash for it. Six
independent copies of round 1's `queries/adcs.py` survive in the job tmp
(`critic_l2a/adcs.orig`, `critic_l2a/tree.adcs.orig`, `l2a/adcs_shipped.py`,
`after/queries/adcs.py`, `tree1/queries/adcs.py`, `critic_l2a/tree/queries/adcs.py`) and all six are
**byte-identical**, sha256 `3bee3eca…`; three copies of round 1's `tests/test_adcs.py` agree at
`b08f2744…`. The other three test files are identical between rounds. The reconstruction is
validated by an independent datum: it runs **5384 passed**, exactly round 1's reported number.

Mutation: `_target_domains: set[str] = field(default_factory=set)` -> `list`/`default_factory=list`,
and `.add(...)` -> `.append(...)`. Applied under the discipline the two bytecode traps require —
anchor asserted present, `count == 1`, hash moved after write, restored, hash moved back — and
proved observable in behaviour before any test result was trusted (`module.__file__` asserted to the
real repo; the accumulator fed two agreeing rows returns `['PHANTOM.CORP', 'PHANTOM.CORP']` and
`target_domain == ''`).

| tree | suite | mutation |
|---|---|---|
| round 1 (3 of the 5 new tests) | 5384 passed | **SURVIVES** — 5384 passed |
| round 2 (5 new tests) | 5386 passed | **KILLED** — `AssertionError: assert 'CORP' == 'PHANTOM.CORP'` in `test_escalation_keeps_one_domain_that_several_rows_agree_on`, 1 failed / 5385 passed |

The value the killed assertion reports is `CORP` — the fabricated domain, back. Every live finding
repeats its target domain over 2–4 rows, so under a list every principal reaches `len >= 2`, the
consensus reads a principal's own repeats as a disagreement and returns `""`, and the defect returns
**on the live graph with the whole suite green**.

The other four mutations, each killed by the semantically correct test:

| mutation | result | killed by |
|---|---|---|
| target overrides source (`acc.target_domain or _domain_from_principal(g_name) or None`) | killed | `test_escalation_across_a_trust_names_the_actor_not_the_victim` — `assert 'PHANTOM.CORP' == 'GHOST.CORP'` |
| `or None` dropped | killed | `test_escalation_falls_back_to_a_name_when_no_target_carries_a_domain` |
| guard truthiness dropped (`if u_domain:` removed) | killed | `test_escalation_falls_back_to_a_name_when_no_target_carries_a_domain` |
| consensus first-wins (`== 1` -> `>= 1`) | killed | `test_escalation_into_two_domains_at_once_names_neither` — `assert 'WRAITH.CORP' == '(unattributed)'` |

## G2 — the cross-domain measurement

Three trees built from `git archive master` plus each round's five files, run against the live
forest through a harness that asserts `queries.adcs`, `queries.base` and `utils.findings` all
resolve inside the tree under test (the editable-install `.pth` otherwise silently imports the real
repo). Provenance printed and checked on all six runs.

Lifted (30 findings): round 1 changes **3** domain values, round 2 changes **1**. Production (12
findings): both change **1**; **0** fingerprint changes; **0** other field changes.

**The comparator was proved able to detect a move**, twice:

* a deliberate `extra["ZZ_CONTROL"]` added to the branch surfaces as **12** OTHER field changes;
* `extra['objectid']` suppressed in **both** master and branch — forcing the names fingerprint
  regime — makes the same single domain repair move that finding's fingerprint,
  `47a4ca02…` -> `4f4d2e88…`, at `domain=1 fingerprint=1 other=0`.

The second control is not decoration: it is the empirical proof that the "0 fingerprints moved"
result is **conditional on the `extra['objectid']` regime** and is not a property of the change.

## G3 — the residual nobody had closed. NOT reachable; recorded, not blocking

With round 2's shape, a source that derives nothing AND a target carrying no `domain` property
yields `None`, so `_attribute_domain` runs the name parser on the target name and the fabrication
returns.

Established by query, not by reading:

* five `:Domain` nodes; exactly two carry no `domain` property — `REVENANT.CORP` and
  `CHILD.WRAITH.CORP`, uncollected stubs, one node each;
* `MATCH (g)-[r:ADCSESC…*1..3]->(u) WHERE u.domain IS NULL` returns **0 rows** at any label and any
  depth — no ESC target on this forest lacks the property;
* neither stub is an ESC target at all;
* their only edges are trusts: `CHILD.WRAITH.CORP` `SameForestTrust` x2, `REVENANT.CORP`
  `CrossForestTrust` x1.

So the residual is **structural, not live** — not a blocker. It stays dangerous in shape: those two
would derive `CORP` and, worse because it is plausible, **`WRAITH.CORP`**, silently filing a
child-domain finding under the parent. Collect either domain, or land an ESC edge into one, and it
goes live.

## G4 — what the rounds may have missed

**Complexity**, `radon cc` against master as the baseline: `_EscalationAccumulator.add` B(7) ->
**B(8)**, `ADCSEscalationQuery._emit_principal` B(7) -> **B(9)**, module average A(3.588) ->
A(3.667). All three claims confirmed. `xenon --max-absolute C --max-modules B --max-average A`
passes.

Is B(9) justified? Each of the three branches in the `domain=` expression is load-bearing — all
three are killed by their own mutation above — so none is *avoidable*. But the complexity is
**relocatable**, and the gate measured the alternative rather than asserting it: reduce the
expression to `domain=None` and the method is B(7); extract it into a module-level
`_resolved_domain(g_name, acc)` and the method is B(7) with the helper at A(3) and the module
average **3.474**, below both master's 3.588 and the shipped 3.667. Advisory, not a gate failure —
xenon's rank-C ceiling is a floor, not a target, and the owner has asked for small units.

**The 12 -> 13 column widening.** A short row is *silently skipped* by
`utils.row_processor.process_rows`, so a fixture left at the old width yields zero findings and any
test not asserting a finding still passes — counting call sites cannot settle this. The gate wrapped
`process_rows` for the whole suite: **668** escalation rows, all at `min_columns=13`, exactly **1**
skipped, and that one is `test_escalation_a_row_shorter_than_the_return_clause_is_skipped_not_mis_indexed`
feeding `esc_row(...)[:7]` deliberately. Nothing else in the tree depends on this query's arity or
column order. `tests/test_display_cap_unit.py` needed no edit only because it imports `esc_row` from
`tests/test_adcs.py`; the "twelve columns" in `tests/test_exploit_commands.py:1555` is
`ReadGMSAPasswordQuery`, a different statement.

**D9.** Confirmed by AST, independently of the suite's own sweep: the set of interpolated
expressions in every `query = f"""…"""` and `run_query(...)` body in `queries/adcs.py` is
`{_OWNED_CA, _TIER0_SOURCE, self.domain_filter x5}` on master and **identical** on the branch —
0 added, 0 removed. `u.domain` is a literal RETURN column, not an interpolation.

**`uv run make check` exit 0** — 5386 passed, 99.78% coverage against a 97% floor.

### Equivalent mutant, do not write a test for it

Moving the `_target_domains` accumulation from before the `_seen_edges` early return to after it.
Measured **byte-identical live findings in both scopes** (12 production, 30 lifted) and **5386
green**. The first row of each `(technique, target)` pair passes the guard either way and the set
de-duplicates the rest, so no input on this graph makes the position observable. Name collisions do
exist on this forest, which is why this was measured rather than reasoned about.

### Found by the gate, not by either round

* **`u.domain` reaches the report without the sanitisation the derivation applies.**
  `_domain_from_principal` drops any candidate failing `DOMAIN_FILTER_RE`, a 253-character bound or
  `_DOMAIN_LABEL_RE`, explicitly because names are attacker-controlled and the domain column is
  output no reporter had to escape before. A caller-supplied `domain=` bypasses all three —
  `_resolve_domain` returns it as-is. **Pre-existing house pattern, not introduced here**:
  `dnsadmins_members`, `ou_control`, `gpo_control`, `tier_zero_reach`, `unconstrained_delegation`,
  `krbtgt_password`, `missing_laps` and `adcs_golden_cert` all pass `str(dom) if dom else ""`.
  Recorded so the next reader does not rediscover it; closing it is its own wave.
* **The rounds differ in a third way the brief did not name.** Round 1 guarded the accumulation with
  `isinstance(u_domain, str) and u_domain` and stored the raw value; round 2 guards with
  `if u_domain:` and stores `str(u_domain)`. That widens accumulation to non-str truthy values.
  Round 2 is the safer of the two — `record()` raises `TypeError` on a non-str `domain`
  (`queries/base.py:596`), so without the `str()` a non-str property would abort the finding, while
  round 1's guard would have silently dropped the value. The code comment justifying it names
  `queries/acl_analysis.py`'s `add` as the precedent, but that site does an *unconditional*
  `str(rel_type)`, not "`str(...)` on a truthy value"; the closer precedents are the eight
  `str(dom) if dom else ""` sites listed above. A pointer nit, not a defect.

---

## Reviews

Three independent reviews ran in parallel between the rounds, read-only on the repo and mutating
only in their own copies.

**Everything in this section is the orchestrator's account of the review round, not gate-measured.**
The reviews' verdicts were held in the orchestrator's context and never persisted to disk. The gate
did not observe them and does not present them as if it had. Where a review's claim was cheap to
check the gate checked it, and those spot-checks are marked **[gate-verified]**.

The gate's own independent evidence of what review produced is the round 1 -> round 2 diff, which it
reconstructed and read in full: the source-first prefix on the `domain=` expression; the guard
change; the two new `target_domain` docstring paragraphs (var-length PREFIX matching, and NULL-beside-
populated not being a tie); the `_emit_principal` comment block on the conditional fingerprint
exemption; two tests added and one renamed and extended.

### Review A — blind adversarial critic (never saw the builder's brief or report)

**FAIL.** 16 mutations, two HIGH findings, both of which shaped round 2:

* **The dedup is load-bearing and unpinned.** `set`->`list` + `.add`->`.append` silently reverts the
  fix on the live graph with all 5,384 tests green. Its diagnosis of *why* is the useful part: round
  1's three tests drove one row, or two rows with two *different* domains; nothing drove >= 2 rows
  carrying the **same** non-empty `u.domain` — the shape 100% of live findings take. This produced
  the G1 pin. **[gate-verified]** — reproduced end to end above.
* **Cross-domain ESC attributed to the victim.** Round 1 overrode the documented source-first order
  unconditionally; reachable via the two `GHOST.CORP` principals, hidden only by `_TIER0_SOURCE`.
  **[gate-verified]** — the regression table above.

Its survivors: the two isinstance-guard halves (which forced the guard change), the `set`->`list`
headline, the fixture-default mutant, and one **equivalent mutant** — accumulating after the
`_seen_edges` early return. **[gate-verified]**: byte-identical live output in both scopes and 5386
green; it could diverge only if two distinct `:Domain` nodes shared a display name with different
`domain` values.

### Review B — code-quality lens. **This is the reviewer whose blocking finding was WRONG.**

Its blocking #1 held that `domain=acc.target_domain or None` "re-invents the exact domain the change
exists to remove", and demanded a bare `domain=acc.target_domain`. Refuted three independent ways:

1. the round-1 builder's own mutation M3 was exactly that change and already **failed two pins**;
2. Review A's independent M3 **caught** it — `assert '(unattributed)' == 'CORP.LOCAL'`;
3. Review C measured four cases: it regresses **three of four** from a correct domain to
   `(unattributed)`, improving only the narrow "no target domain AND non-deriving source" case.

The gate's own M2 (`or None` dropped) is the same mutation and is killed by
`test_escalation_falls_back_to_a_name_when_no_target_carries_a_domain` — **[gate-verified]**, a
fourth independent refutation.

Review B **self-corrected twice**, which is worth recording as method rather than as failure: it had
cleared ":Domain nodes carry `domain`" **by inference**, and the live count refuted it for two nodes
— *strengthening* its own finding; and it withdrew its own `FINGERPRINT_SCHEME`-bump remedy as
disproportionate once measurement showed the names branch unreachable here.

Its findings that **did** land: the `target_domain` docstring asserted `""` "when a target carried no
property" while the guard skips NULLs rather than breaking the tie; the consensus spans var-length
intermediates, not only terminal targets; the guard diverged from the house idiom; and `add()` had
grown with nothing pinning the added branching.

**Caution, recorded deliberately:** Review B attributed live-graph measurements to Review C that C
never performed — C had no working DB credentials and said so. The underlying facts were
corroborated elsewhere, but the attribution was false. **Treat Review B's "reproduced:" outputs as
unverified unless separately confirmed.**

### Review C — independent live verifier

Essentially PASS on the numbers, and the source of the round's two most consequential corrections:

* **It corrected the stated cause of the defect.** Every earlier brief blamed the *source's* name.
  C established that `_domain_from_principal('(PHANTOM.CORP) S-1-5-…-2213')` returns `''` while
  `_domain_from_principal('PHANTOM.CORP')` returns `'CORP'`, so the fabricated value comes from
  `_attribute_domain`'s **target arm parsing the target's NAME**. That reframing is what made
  source-first-plus-target-property correct rather than a target override. **[gate-verified]** — see
  "The defect and its measured cause" above.
* **The zero-fingerprint result is conditional on the `extra['objectid']` regime**, established by
  construction. **[gate-verified]** — the gate's own P2 control reproduces it,
  `47a4ca02…` -> `4f4d2e88…`.

Every C claim carried a positive control that fired (perturbed `dcsync` domain -> 1 gone / 1 new;
`--diff` -> new 1 / fixed 1; suppression -> 0 of 1 still matching; `--fail-on-new` -> exit 2).

**Nuance worth keeping:** C found that **no `domains` counter over `Finding.domain` exists in the
code**. The only "domains" surface is `--list-domains`, which reads the graph, not findings. The
round-1 brief asked for a "domains counter" delta and the builder computed the distribution itself
from the report. Not a contradiction, but the counter is not a product surface and must not be
described as one.

---

## Corrections builders and the gate made to the orchestrator's briefs

**Round 1 builder:**

1. The brief's framing hid the real argument for reading the *target*. Passing `g.domain` — the
   source's own property — **cannot work**: the one defective row's source is a `['Base']`-only node
   with **no `domain` key at all**, so a source-side fix is null on exactly the row that has the
   defect. That is a stronger argument than the brief's "11 of 12 already agree".
   **[gate-verified]**: `keys(n)` on that node is `['domainsid', 'lastseen', 'name', 'objectid']`.
2. "Local, does not touch the derivation" was true of `base.py` but not "one file" — the 12->13
   widening forced four test files to move.
3. The brief specified **no rule** for a roll-up whose targets sit in different domains, and that
   state is reachable.

**Round 2 builder:**

1. **The brief's stated cost for shape (a) did not exist.** It claimed a `queries/base.py` change was
   needed; `_resolve_domain` already treats a non-`None` domain as authoritative, so source-first is
   restored at the single call site with `base.py` untouched. The brief would have pushed the build
   toward shape (b) on an invented cost — the most consequential brief error of this wave.
2. **The brief's multiplicity numbers came from the wrong population.** `ENTERPRISE ADMINS` (9),
   `DOMAIN ADMINS` (9) and `ALICE` (5) are excluded by `_TIER0_SOURCE` and are not in this query's
   output at all; those figures were from the lifted run, relayed as production. Real production
   multiplicity is 2–4 rows, with 10 of 12 principals carrying >= 2 rows that agree.
3. Its own hypothesis, measured and refuted: round 1's override was expected to also suppress exploit
   commands via the realm-provenance guard. It does not — `adcs_escalation` sits in the deliberately
   excluded catalogue, so `commands_for` returns before the guard is reached.
4. The forest holds **zero ESC13 edges** and all live paths are length 1, so the
   `P -[ESC13]-> Group -[ESC1]-> Domain` case in the docstrings is BHCE semantics, not something this
   graph exercises. The wording was made precise rather than dropped. **[gate-verified]**: 0 ESC13
   edges, 91 ESC edges total, path-length histogram `[[1, 91]]`.

**Merge gate (this document):**

1. The brief said the rounds "differ only in the `domain=` expression and the absence of the new
   test". They differ in **three** ways: the third is `add`'s guard —
   `isinstance(u_domain, str) and u_domain` storing the raw value (round 1) versus `if u_domain:`
   storing `str(u_domain)` (round 2). Not incidental; it was the deliberate response to Review A's
   surviving isinstance-guard halves.
2. Round 1 carried **three** of the five new tests, not two. 5384 + 2 = 5386 reconciles.
3. Also relayed as fact by the brief and **[gate-verified]** true: `g.objectid` is present and
   non-empty on all **91** live ESC rows (0 null, 0 empty), which is what makes the
   `FINGERPRINT_SCHEME` decision safe.

---

## Verdict

**MERGE.** G1–G4 all pass; G3 is structural and not a blocker. Committed on `wave-l2a-domain`,
fast-forwarded into local `master`, branch retained, nothing pushed.
