# Wave L1 — `tier_zero_reach`: the hop count and the target it belongs to

Branch `wave-l1-reach` → `master`, fast-forward. Builder: Opus (two rounds). Blind critic: Opus
(confirmed the behaviour fix correct, could not break it, failed the wave on missing pins).
Orchestrator re-verification: the four reorderings re-derived and re-run on the round-2 tree, the
tie-break rank re-partitioned against the live graph, and correctness rebuilt from independent
ground truth rather than from the query's own aggregate.

**Round 1 verdict: FAIL** — behaviour correct, property unheld. **Round 2 verdict: PASS.**

Live gate: reference forest, read-only, **1,520 nodes / 16,663 relationships** (verified before
use). 5381 tests, 99.78% coverage, `make check` exit 0. Commit `8fb52eb`.

## The defect

`min(length(p))` beside `head(collect(DISTINCT t))` were **two independent aggregations over one
group**: the distance to the *nearest* Tier-0 asset, and an arbitrary unordered member of the
reachable set. Nothing tied them, so a CRITICAL finding could name a target it does not reach in
the hop count it reports.

Rebuilt from scratch for this review: 451 `(source, target, min-length)` ground-truth rows
enumerated from the graph with the same path predicates but **no** `min([...])` construct, then the
argmin computed in Python. Three properties checked per finding:

| property | HEAD (`31a097d`) | branch |
|---|---|---|
| the hop count belongs to the NAMED target | **17/18** | 18/18 |
| the reported length is the true minimum | 18/18 | 18/18 |
| the target is the deterministic pick | 13/18 | 18/18 |

The one real violation: `HR@PHANTOM.CORP` reported *"reaches Tier-0 in 1 hop(s)"* naming
`GHOST.CORP`, whose real distance is **2**; the genuine 1-hop target is `DNSADMINS@PHANTOM.CORP`.
A cross-domain claim carried on a same-domain hop count. Note P2 never failed — **the minimum was
always right; only the pairing was wrong**, which is exactly why no length-based check could ever
have found this.

## Round 1: correct behaviour, unheld property

The `min([length, rank, objectid, name])` rewrite is right and the critic could not break the
*value*. It could break the *plumbing*. One aggregate makes the two cells **derivable** from one
value; it does not make them **inseparable**, and the round-1 tree had nothing asserting that the
handler's positional unpack and the statement's `RETURN` order agreed. The module docstring merely
*described* the order, and the `min_columns`-vs-arity sweep counts columns, so it passes on every
permutation of them.

### The four reorderings, re-derived and re-run on the round-2 tree

Anchors had moved (round 2's arity change made `best[2]` → `best[3]` and `min_columns` 7 → 8), so
each was re-derived from the current source rather than replayed. Every mutation asserted
`old in source`, `count == 1`, hash changed after write, statement text observably changed in a
fresh interpreter, then restored with the hash asserted back.

| | reordering | round 1 | round 2 | caught by |
|---|---|---|---|---|
| R1 | `owned, sid, lbls, dom` → `owned, dom, lbls, sid` | survived, silent | **FAILS** | projection pin |
| R2 | target-name column moved behind `sid` | survived, silent | **FAILS** | projection pin |
| R3 | `owned, sid, lbls, dom` → `lbls, sid, owned, dom` | survived, silent | **FAILS** | projection pin |
| R4 | swap the two `best[…]` indices, both `AS` aliases intact | survived | **FAILS** | projection pin **+** the one-aggregate test |

**R1's live consequence is what makes the pin load-bearing rather than tidy.** Applied to the
round-2 tree and run against the live graph: **18 findings, 2 unique fingerprints** (was 18),
`extra['objectid']` becoming a domain NAME — `PHANTOM.CORP` ×15, `WRAITH.CORP` ×3 — at **exit 0**
and **`complete: true`**. Two baseline pins ("the fingerprint keys on the source SID", "0 duplicate
fingerprints") destroyed by a column swap, with nothing in the run saying so.

**R4 is the one that dictates the pin's shape.** It keeps every `AS` alias in place and swaps only
the indices behind them. Measured both ways:

```
shipped pin (raw expression text)
  baseline: ('s.name', 'best[0] AS path_length', 'best[2] AS target_objectid', 'best[3] AS reached_name', …)
  under R4: ('s.name', 'best[3] AS path_length', 'best[2] AS target_objectid', 'best[0] AS reached_name', …)
  differ -> CATCHES

counterfactual pin (columns named by AS alias)
  baseline: ('s.name', 'path_length', 'target_objectid', 'reached_name', 'owned', 'sid', 'lbls', 'dom')
  under R4: ('s.name', 'path_length', 'target_objectid', 'reached_name', 'owned', 'sid', 'lbls', 'dom')
  identical -> BLIND
```

`test_the_projection_matches_its_column_list_and_the_fixture_width` compares the `RETURN` clause
against `RETURN_COLUMNS` as **expression text**, and cross-checks `len(tuple_row())` against it so
the fixture every other test drives cannot drift from the shape the server actually sends.

## Round 2's corrections to the orchestrator's briefs

* **The brief asked for `STARTS WITH 'S-1-'`. Round 2 refused it and shipped `CONTAINS 'S-1-5-'`.**
  BloodHound keys a domain's BUILTIN groups as `<DOMAIN>-S-1-5-32-<RID>`, so the anchored form
  matches nothing at position 0 for them. Re-measured here: it demotes exactly **29** Tier-0 groups
  into the container bucket — and below the GUIDs inside it, which is worse than the bias it was
  meant to fix. All 29 enumerated and all are `Group`s: every `ADMINISTRATORS`, `ACCOUNT
  OPERATORS`, `SERVER OPERATORS`, `PRINT OPERATORS`, `BACKUP OPERATORS`, `INCOMING FOREST TRUST
  BUILDERS`, `PERFORMANCE LOG USERS`, `DISTRIBUTED COM USERS`, `CRYPTOGRAPHIC OPERATORS` across
  `GHOST`/`PHANTOM`/`WRAITH`, plus `ENTERPRISE DOMAIN CONTROLLERS`. Round 2 was right.
* **Correction to round 2's own phrasing:** 2 of the 29 are not `S-1-5-32-<RID>` at all but
  `<DOMAIN>-S-1-5-9` (`ENTERPRISE DOMAIN CONTROLLERS`). The *rule* is `<DOMAIN>-` prefixing, not
  the `-32-` BUILTIN authority specifically.
* **The brief said one target cell changed. Measured HEAD → branch: five did.** Only **one** was
  *wrong* (`HR@PHANTOM.CORP`); the other four were arbitrary-but-true picks replaced by
  deterministic ones. "One target cell changed" is true of the **rank in isolation**, not of the
  wave. Verified by neutralising only the `CASE` and re-running live: exactly 1 of 18 moves, and it
  is `ORGANIZATION MANAGEMENT@WRAITH.CORP` → the Tier-0 **OU** `MICROSOFT EXCHANGE SECURITY
  GROUPS@WRAITH.CORP`, the example the docstring cites.
* **The brief implied "the string test IS the label test". It is not** — see below.

## The tie-break rank, verified independently

287 Tier-0 nodes. `CONTAINS 'S-1-5-'` splits them **111 rank-0 / 176 rank-1**, with **0
disagreements** against a labels test (`User ∪ Group ∪ Computer ∪ Domain ∪ ADLocalGroup`). Rank-1
is 106 CertTemplates, 20 GPOs, 19 Containers, 13 OUs, 6 AIACA, 5 RootCA, 4 EnterpriseCA, 2
NTAuthStore, 1 unlabelled — every one GUID-keyed, every GUID starting `0`–`F`, all below `S`.

**The agreement is real but NOT structural, and the "0 disagreements" number must stay scoped.**
Swept over the whole 1,520-node graph instead of the 287-node Tier-0 subset: **19 disagreements**.
Twelve are `Group`-labelled with no `S-1-5-` objectid (`EVERYONE@…` = `S-1-1-0`, and the
`S-1-18-*` claims `AUTHENTICATION AUTHORITY ASSERTED IDENTITY` / `KEY TRUST` / `MFA KEY PROPERTY`);
seven are `Base`-only nodes carrying `S-1-5-*` orphan SIDs (`S-1-5-32`, unresolved
`S-1-5-21-…-1000`). None is Tier-0 on this forest, which is the only reason the subset agrees.
The code comment and the test docstring both say *"splits **this graph's Tier-0 set**"* — correctly
scoped, and it must stay that way.

**Totality on real input.** 194 reachable Tier-0 targets: 0 NULL objectids, 0 NULL names, 194
distinct objectids, 194 distinct after casefolding, 194 distinct after NFKC, 0 non-ASCII, and no
duplicate objectid anywhere in the Tier-0 set. The 3-part key `(rank, objectid, name)` is distinct
on all 194 — a **total order**. `CONTAINS` is case-sensitive where `_is_tier0`'s regex carries
`(?i)`; moot here, 0 nodes carry a lowercase `s-1-5-`.

**Why objectid must precede name, measured:** across those same 194 targets there are only **182
distinct names**. Ordering on the name before the objectid would leave 12 targets ambiguous — the
order would not be total. Separately, 13 Tier-0 display names belong to 2–3 distinct nodes each
(`ADMINISTRATOR@PHANTOM.CORP` is both a CertTemplate and the RID-500 User); a 14th group of 6
shares a NULL name, which is not a display name and is correctly excluded from the docstring's
count.

## Blast radius

* **Fingerprints: 0 of 408 moved.** Control run to prove the comparison can report a move —
  perturbing one fingerprint in the new set yields symmetric difference 2. It does.
* **Regime A verified by execution, not by reading `findings.py`.** With `extra['objectid']`
  truthy, two findings differing only in `target_objectid`, and one carrying none at all, all three
  hash identically. All 18 live findings are in regime A. **In regime B `target_objectid` DOES
  enter the basis** — verified with `sid=None` and `sid=""`, fingerprints diverge — so a principal
  without a SID would fingerprint differently than before. Not reachable here: **0 of 320**
  enabled User/Group candidate sources lack an objectid.
* **Chains are purely additive.** `tier_zero_reach` mentions 0 → 25, chains 130 → 155,
  `partial: false` both sides. Checked stronger than "0 lost": all **130 pre-existing chains are
  byte-identical** in the new run and **0 surviving chain got shorter**. This was the real risk —
  `target_objectid` + `reaches_tier0` feeds `utils.chains.tier0_targets`, which marks chain
  *terminals* and could have truncated other queries' chains one hop early. It did not. Bounds not
  approached (155 of 500 chains, 225 of 50,000 expansions).
* **`--exploit-commands` stays inert**, verified live rather than by reading the table:
  `tier_zero_reach` is in `NO_EXPLOIT_COMMAND`, and the 18 findings' `extra` keys after a run with
  the flag on are exactly `objectid, path_length, reaches_tier0, severity_band, source_type,
  target_objectid` — no command key. Worth checking because `--exploit-commands` shipped one
  commit earlier (`31a097d`) and gates rendering on `extra.get("target_objectid")`.
* **D9 holds and nothing new is interpolated.** The Cypher f-string's interpolated expressions are
  byte-identical between `HEAD` and the branch by AST comparison:
  `self.domain_filter, _TIER0_TARGET, self.domain_filter, ESCALATION_EDGES_RE, _TIER0_SOURCE,
  _OWNED_S`. The new `CASE` is entirely literal text.

## What both rounds missed

**The HTML graph gains 18 drawable edges.** `utils.reporters.html_reporter._row_objectids` falls
back to `source_objectid(f)` + `extra['target_objectid']`, and requires *both* ends
("one alone draws no edge, so it draws no node either"). Before this wave `tier_zero_reach`
supplied no target objectid, so **0 of its 18 findings were drawable**; now all 18 are, and the
report's drawable edge count goes **138 → 156**. Additive and arguably an improvement — the
escalation edge is now clickable — but it is a reporter behaviour change that neither round
measured and nothing pins.

**Everything else on the column-count/order front was caught.** Enumerated rather than eyeballed:
the only things in the tree that depend on this query's arity or column order are the handler's own
positional unpack and `min_columns=8`; `EXPECTED_MIN_COLUMNS` and the automatic
`test_min_columns_matches_the_arity_of_its_own_statement` sweep in
`tests/test_queries_cypher_contract.py`; the `CORPUS` row in `tests/test_finding_domain.py`; and
`tests/test_tier_zero_reach.py`. The other two generic per-query row corpora
(`tests/test_exploit_commands.py::_CORPUS`, `tests/test_reporters_base.py::_PRINTING_CORPUS`) do
not reference this query, and `tests/test_overrides.py` reads statement *text*, not rows. Round 2
touched the two shared modules only because existing arity sweeps forced it to — which is the
sweeps working, not luck.

## Survivors and non-tests

* **Equivalent mutant — do not write a test for it.** Dropping `, s.name` from
  `ORDER BY owned DESC, path_length ASC, s.name`. Measured: live output byte-identical across all
  18 findings including their order, and 5381 tests green. It removes a deterministic tie-break
  among rows sharing `(owned, path_length)`, but no observable difference arises.
* **`coalesce(s.enabled, true)` and `(s:User OR s:Group)` remain unpinned.** Pre-existing,
  untouched by this wave, and out of its scope. Recorded so the next wave does not rediscover them.
* **`--diff` cannot see this class of change**, and `report.sarif` equality is vacuous. Both are
  measured, not inferred — see the baseline pins.
