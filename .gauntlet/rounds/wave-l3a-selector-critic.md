# Wave L3a — `_DOMAIN_SELECTOR` becomes a node-pattern `WHERE`: merge gate

Two build rounds, three review lenses, one merge gate. Verdict **MERGE**, committed on
`wave-l3a-selector` and fast-forwarded into local `master`. **Not pushed** — `origin/master` stays
at `31a097d`.

The change: `_DOMAIN_SELECTOR` moves from the Cypher property map `` {domain: $domain}`` to the
node-pattern predicate `` WHERE ({alias}.domain = $domain)``, at **86 sites across 49 statements**.
Semantics are intended to be identical; the stage adds no new predicate arm. A `WHERE` is wanted
only because it can hold a disjunction and a property map cannot, which is what L3b needs.

Everything below marked **gate re-measured** was reproduced by the merge gate from scratch, in
`/home/kali/.claude/jobs/7c0049b1/tmp/l3a_gate/`, against the live reference forest — census
verified at **1,520 nodes / 16,663 relationships** on Neo4j 4.4.42 before anything else was
believed, read-only throughout (the tool's own `CREATE (n:BhqcReadOnlyProbe)` probe is refused by
the server with `Neo.ClientError.Statement.AccessMode`).

---

## The harness trap that came first

The round-2 builder's own first four-scope comparison **silently dropped the `-d` flag** and
reported `408/408/408/408, 0 moved` — a green result computed over four copies of the same
unscoped run. Only implausible counts caught it.

Every scoped run this gate made asserts, from that run's **own report**, that the scope applied:
`meta.domain_filter_state` and `meta.domain_filter`, checked before any count was read, including
in the mutated runs used as sensitivity controls. **Gate re-measured**, branch and master both:

| scope | `domain_filter_state` | `domain_filter` | findings |
|---|---|---|---|
| (none) | `unfiltered` | `""` | 408 |
| `WRAITH.CORP` | `matched` | `WRAITH.CORP` | 123 |
| `PHANTOM.CORP` | `matched` | `PHANTOM.CORP` | 288 |
| `GHOST.CORP` | `matched` | `GHOST.CORP` | 15 |

Four distinct counts, so the trap could not have hidden here even unasserted — but the assertion is
what makes that a fact rather than a coincidence.

## Round 1 — `coalesce`, and the regression it bought

Round 1 rendered `` WHERE (coalesce({alias}.domain, '') = $domain)``, to keep the property map's
handling of a missing `domain` key. It measured as a real regression, and this gate **re-derived it
independently** by rewriting all 86 selectors of the captured branch statements and re-PROFILEing:

* `acl_analysis` on `WRAITH.CORP`: **2,007 -> 18,771 dbHits, 9.35x.** The plan reverses.
  `NodeByLabelScan g:Group` -> `Filter cache[g.domain] = $domain` -> `Expand(All) (g)-[rr]->(u)`
  **rows=67** becomes `AllNodesScan u` **rows=1,520** -> `Filter coalesce(u.domain,"") = $domain`
  -> `Expand(All) (u)<-[rr]-(g)` **rows=9,972**.
* Per-scope run totals **+12.3% / +0.8% / +11.9%** (WRAITH / PHANTOM / GHOST), matching the
  builder's "+12% / +0.8% / +12%".
* Cause: `coalesce` is opaque to the cardinality estimator, where a bare comparison is a
  selectivity hint on the pattern.

## Round 2 — the bare predicate, and the equivalence that licensed it

Round 2 dropped the `coalesce`. The equivalence argument is that the two spellings disagree on
exactly one value, `$domain = ''`. **Gate re-measured on the live graph**: with `$domain = ''`,
`coalesce` matches the **27** property-less nodes and the bare form matches **0**; on every real
value the property map, `coalesce` and the bare form agree exactly (`WRAITH.CORP` 913,
`PHANTOM.CORP` 485, `GHOST.CORP` 93, the lower-case `wraith.corp` 1, a non-existent domain 0).

That value is unreachable, and the gate checked **three** independent reasons, not the two claimed:

1. `DOMAIN_FILTER_RE = ^[A-Za-z0-9._-]+$` — the `+` requires at least one character, so a validated
   value is never `''`.
2. `_validate_domain_filter("") -> ""` -> falsy `_domain_value` -> `domain_filter` is `""` ->
   `__format__` returns `""`, so **no selector text exists** to carry the predicate.
3. `_bound_parameters()` binds `domain` only `if self._domain_value`. Unscoped, the parameter is
   **not bound at all** — `{'tier0_sids': [], 'owned_sids': []}` — so even a hand-written
   `` WHERE (u.domain = $domain)`` in a plugin would be a server-side `ParameterMissing`, never a
   silent `$domain = ''`.

## The performance claim, restated precisely

Claimed: the PROFILE tree is byte-identical to master's on 49/49 statements in all three scopes.
**Gate re-measured, and the claim is true with one qualification the builders did not state.**

Comparing a fresh master capture against a fresh branch capture, **4 of 50 statements differ in all
three scopes** — indices 15, 16, 17, 20. The difference is *not* the change. Those are exactly the
four statements carrying the tool's own wall-clock cutoff literal (`cutoff`, a D9-allowed dynamic):
master's capture baked in `1780927088`, the branch's `1780927101`, thirteen seconds later. One of
them also perturbs an `EstimatedRows` float in the last digits (`0.027200000000000002` vs
`...005`). Master's own WRAITH capture (`...088`) differs from master's own PHANTOM capture
(`...089`) for the same reason.

Hold that literal constant and the claim is exact, and stronger than stated:

* **50/50 plan trees identical** in each of the three scopes — including the one unscoped
  domain-enumeration statement — with **every** arg kept: `operatorType`, `identifiers`, `Details`,
  `EstimatedRows`, `Rows`, `DbHits`, `Order`, `PageCacheHits`, `PageCacheMisses`, `Memory`,
  `GlobalMemory`, `planner`/`runtime` and their versions. Nothing had to be normalised away.
* The volatility floor is **0**: master profiled twice, all fields kept, differs on 0/50.
* Per-scope dbHits over the 49 domain-scoped statements: **134,685 / 211,557 / 37,651**, master and
  branch identical, reconciling with the source comment exactly. The comment's figures are the
  49-statement totals; the 50-statement totals are each 268 higher, the constant cost of the
  unscoped domain-enumeration statement.
* Sensitivity control: the same harness scores the `coalesce` variant at +16,519 / +1,682 / +4,467
  dbHits. It is not a comparison that cannot see a change.

So: **byte-identical covers the whole plan tree and every counter Neo4j 4.4 exposes. It does not
cover statement text**, which differs at all 49 sites by construction and at 4 of them additionally
by a clock reading.

## The injection surface the rewrite created, and the check that closes it

The alias rides in the **format spec**, and a spec is ordinary runtime text — an f-string can build
one. The D9 sweep now requires every spec in a Cypher f-string to be literal, but D9 walks
`pathlib.Path("queries").glob("*.py")` and `docs/plugins.md` states it "cannot see your file".

**Gate re-measured, rebuilt from scratch**: an out-of-tree plugin in a scratch directory, loaded
with `--plugins --plugin-dir`, taking its spec from a value handed back by the server, spec
`u.domain = $domain OR true OR u`.

* With `_DomainSelector.__format__` as shipped: `ValueError: not a Cypher node alias: 'u.domain =
  $domain OR true OR u'`, recorded as that query's failure, `complete: false`, **exit 3**.
* With **only** the `_CYPHER_ALIAS_RE` arm deleted (anchor asserted present, count 1, file hash
  moved, the loaded module re-read to prove the edit observable, then restored to the original
  hash): **99 findings** — GHOST.CORP 7, PHANTOM.CORP 52, WRAITH.CORP 40 — at **exit 0**,
  `complete: true`, `errors: null`, and `domain_filter_state: matched` still asserting the scope
  held. Live truth for `-d GHOST.CORP` is 7. The arm is load-bearing, exactly as claimed.

The gate's payload round-trips through Bolt rather than being read off an object, because the
reference forest contains no object so named and the gate may not write. The code path exercised —
a non-literal spec reaching `__format__` — is identical; in a real forest the string is an AD
attribute an attacker who can create or rename an object controls verbatim.

## The plugin break, both halves

Verified with the template `docs/plugins.md` publishes **on master**, extracted verbatim from
`git show master:docs/plugins.md` and loaded via `--plugin-dir`. **Gate re-measured:**

| | master | branch |
|---|---|---|
| unscoped | exit 0, 113 critical, `complete=true` | exit 0, **113 critical**, `complete=true` |
| `-d WRAITH.CORP` | exit 0, 68 findings, `complete=true` | **exit 3, 0 findings, `complete=false`** |

The unscoped half is master's numbers restored. The scoped half is the breaking change, and it is
the important one: it raises `ValueError: the domain filter renders per node` rather than dropping
the filter, so a plugin cannot quietly run unscoped under `-d`. `docs/plugins.md` gained the
migration note and the `{self.domain_filter:<alias>}` rule; no other document publishes the old
spelling — the only two remaining occurrences are inside the migration note's own `diff` block.

## The three review lenses

* **Lens 1 — the `coalesce` cost.** Established that the round-1 spelling was not free and produced
  the 9.35x `acl_analysis` number that forced round 2. Re-derived here.
* **Lens 2 — the plugin break.** Established that checking the spec before checking whether a
  filter is set broke every plugin written from the published page **in unscoped runs**, where
  nothing is being scoped. That is what `test_d13` now pins, and what the `if not self: return ""`
  ordering exists for. Re-derived here at exit 3 / 0 findings / `complete=false` under the wrong
  ordering.
* **Lens 3 — the wrong-alias surface.** Swept all 86 sites and found **25 unpinned** against an
  alias swap, arguing that 24 fail loudly because Neo4j refuses a node-pattern predicate naming an
  unbound variable, and that the one legal-and-silent case,
  `queries/privilege_escalation.py:46 existing_da -> da`, needed a pin. The pin landed and this
  gate confirms it is load-bearing. See the corrections below for where the lens's account is
  incomplete.

## Corrections the gate makes

* **"Byte-identical on 49/49" is true only with the clock held constant.** Four statements carry a
  wall-clock cutoff literal; two captures taken seconds apart differ there and in one derived
  `EstimatedRows` float. Nothing to fix — but a future comparison that does not normalise it will
  report a spurious 4/50 delta and, worse, a future *real* delta at those four could be dismissed
  as the clock.
* **The wrong-alias analysis is broader than "24 loud, 1 silent", and its conclusion is stronger.**
  Gate re-measured at the wire level over all 86 rendered selectors:
  * an **unbound** identifier is refused at **86/86** selectors with
    `Neo.ClientError.Statement.SyntaxError` — the loudness claim holds everywhere, not just at 24
    sites;
  * substituting each selector's alias with another alias **of the same statement**: 104
    substitutions, **96 syntax errors, 8 accepted**. The 8 legal-and-silent slots are
    `adcs.py:558 u->g`, `privilege_escalation.py:46 existing_da->da`,
    `privilege_escalation.py:48 u->da`, `tier_zero_reach.py:112 s->t`, `acl_analysis.py:428 u->g`,
    `acl_analysis.py:469 u2->u1`, `ou_control.py:56 s->holder`, `protected_users.py:27 g->u` — not
    one. Widening the candidate set to **every identifier-shaped token** of the statement adds
    `stats.py:203 u->now` and `ou_control.py:56 s->tier0_example`.
  * **All ten are killed by the suite.** Each was applied as a real source mutation (anchor
    asserted, count 1, hash moved, fresh-process read verified, restored to the original hash) and
    each turns the suite red — `test_subject_scoped_queries_filter_the_principal_they_report`,
    `test_every_node_in_both_sections_is_domain_filtered`,
    `test_the_domain_selector_reaches_both_node_patterns_when_filtering`,
    `test_every_stats_match_target_carries_the_domain_selector` and others. So the residual is not
    "one legal case, now pinned" but "ten legal cases, all pinned"; the 25 unpinned sites are
    unpinned only against substitutions the *server* refuses.
* **`NULL` is an identifier-shaped Cypher literal, and it is the one real hole left.** `NULL`,
  `null` and `Null` all fullmatch `_CYPHER_ALIAS_RE`, and `` WHERE (NULL.domain = $domain)`` is
  legal Cypher that evaluates to null — the pattern matches **nothing**. Measured at
  `queries/guest_account.py:23`: rewriting `{self.domain_filter:u}` to `{self.domain_filter:NULL}`
  leaves **the entire suite green (5402 passed)** while the query can only ever return zero rows.
  Every other identifier-shaped non-variable is loud (`true`, `TRUE`, `false` are type errors;
  `count`, `datetime`, `Inf`, `NaN`, `n`, `x` are undefined-variable syntax errors). The blast
  radius is a **false clean**, never a scope escape, and it needs a source or plugin author to
  write `NULL` as a node alias, so it does not block this merge — but the comment's "a rendered
  alias is a Cypher variable and nothing else" is not quite what the regex enforces. Closing it is
  a two-character change to the pattern plus a `test_d12` case; it belongs with L3b.
* **`docs/plugins.md` puts the migration note inside the mandatory-rules list.** The new
  `### Migrating a plugin written before the alias` heading and its `diff` block are inserted
  between the fourth and fifth bullets of "Rules that are not optional". After the closing fence,
  `- **Carry a stable identity.**` and `- **Key on SIDs and BloodHound tags…**` start a *new* list
  under the migration heading. Two rules that are not optional now render as part of a migration
  note. Cosmetic, but the page is the only guidance an out-of-tree author gets. Left as authored:
  a merge gate that rewrites the change under gate stops being a gate. Move the section below the
  list in the next wave.
* **The old comment survives verbatim.** `queries/base.py:50` still reads "because no interpolated
  text varies with the value at all", unqualified. It remains true of the operator's *value* —
  `$domain` never reaches statement text — but it is no longer true of the fragment, which now
  interpolates an alias that varies at all 86 sites. The paragraph immediately below it does state
  the new channel; the older sentence does not point at it.
* **A recorded `__format__` failure lands under kind `unknown`.** Both the injection refusal and
  the aliasless-plugin refusal are recorded as `scope_escape,unknown,ValueError: …` /
  `shadow_creds,unknown,ValueError: …`. The run is correctly incomplete and exits 3, so nothing is
  hidden, but `unknown` is a weaker label than `lint` or `statement` for a failure this
  deterministic.

## Pins, and the mutation that kills each

Every pin below was killed by its own mutation. Each mutation asserted its anchor present exactly
once, moved the file hash, was proved observable in a fresh process, and was restored to the
original hash; the working tree's `git diff` sha256 was `71e3947b…` before and after every one.

| mutation | pin that fails |
|---|---|
| `_CYPHER_ALIAS_RE` arm deleted | `test_d12_a_hostile_node_alias_is_refused_at_render_time` (12/12) |
| `_CYPHER_ALIAS_RE` relaxed to `.*` | `test_d12…` (12/12) |
| `_CYPHER_ALIAS_RE` tightened to `[A-Za-z_]` | `test_d12b_the_alias_check_admits_every_alias_this_tree_writes` |
| one site loses its alias (86 -> 85) | `test_d12b…` |
| spec checked **before** emptiness | `test_d13_an_unscoped_filter_renders_empty_for_every_spec`, `test_a_plugin_written_from_the_old_document_still_runs_unscoped` |
| empty spec returns `""` instead of raising | `test_d6_the_fragment_is_exactly_one_property_selector`, `test_a_plugin_written_from_the_old_document_still_runs_unscoped` |
| doc example reverts to the aliasless spelling | `test_the_documented_plugin_example_scopes_each_node_it_names` |
| a non-literal format spec inside `queries/` | `test_d9_no_ad_derived_value_is_ever_interpolated_into_cypher` |

**The equivalent mutant.** Rewriting the return as
`return self.format(alias=alias) if self else ""` while the leading `if not self: return ""` stays
is **equivalent** — the guard has already returned — and the suite stays green at 5402 passed. It
is not a gap. Moving the guard *below* the spec checks is the same edit with the redundancy removed
and is killed by two pins, above.

## Suite and gates

* **5402 passed, 0 skipped, 0 xfailed** on the branch; **5386 passed** on master. The arithmetic
  reconciles: 5386 + 16.
* The collected **test-ID set** was diffed against master: **nothing removed, nothing renamed,
  nothing lost from a parametrisation**. The 16 additions are 12 `test_d12` parameters plus
  `test_d12b`, `test_d13`, `test_the_documented_plugin_example_scopes_each_node_it_names` and
  `test_a_plugin_written_from_the_old_document_still_runs_unscoped`.
* **0 fingerprints moved** master -> branch in all four scopes (408 / 123 / 288 / 15), each run
  asserting its own `domain_filter_state`. Sensitivity control: dropping the selector at
  `queries/stale_accounts.py:46` moves **2** fingerprints in each of `WRAITH.CORP` and
  `GHOST.CORP`, with `domain_filter_state: matched` asserted in the mutated runs too.
* `uv run make check` **exit 0** — ruff, format check, mypy, `mypy --strict` on the prod surface,
  xenon rank-C, and pytest with coverage at 99.78% against a 97% floor.

## Corrections to the orchestrator's briefs

* The round-2 brief accepted a four-scope comparison whose scope flag was never asserted. The
  builder's own harness dropped it and reported green. Asserting `domain_filter_state` from the
  run's output — not the argv the caller believes it passed — is now a baseline pin.
* The gate brief's "byte-identical on 49/49" needed the clock qualification, and its "24 fail
  loudly, one legal-and-silent case" understated both halves: loudness holds at 86/86 for an
  unbound alias, and there are ten legal-and-silent alias swaps, all of them pinned.
* The gate brief did not name `NULL`, which is the one alias the regex admits that neither names a
  node nor fails loudly.
