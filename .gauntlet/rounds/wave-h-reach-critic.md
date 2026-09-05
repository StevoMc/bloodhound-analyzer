# Wave H — reachability and betweenness (rounds 1 + 2)

Branch `wave-h-reach` → master `98305bf`, fast-forward. Builder and blind critic both on Opus.
Blind critic verdict: **PASS** with four real gaps; round 2 closed those plus a fifth the
orchestrator found, plus the reporter rendering the user asked for.

## Gate

| | round 1 | round 2 | merged |
|---|---|---|---|
| `uv run make check` | exit 0 | exit 0 | exit 0 |
| tests | 4633 | 4654 | **4654** |
| coverage | 99.76% | 99.77% | 99.77% |

Live: findings and fingerprints **byte-identical to master** — 289 default / 408 heavy, **0 lost,
0 new**; `schema_version` 5 → 5; `chains`/`principals`/`risk`/`remediation` identical; only new
top-level key `reach`. Leak sweep 0.

## Correctness: verified three independent ways

- **Blind critic** wrote a non-Brandes reference (exhaustive path enumeration, brute-force sigma) and
  diffed 14 hand graphs x 6 depths, 400 random, 150 dense, 80 tie-heavy DAGs, plus both live runs —
  **0 mismatches**. Floor property held under truncation: 0 violations in 14,615 starved runs.
- **Orchestrator** matched 5 textbook cases exactly, including the **0.5/0.5 tied-path credit split**
  (the part implementations usually get wrong), both collapse directions, self-loops, bidirectional
  pairs, and cross-process determinism (identical sha256 over `PYTHONHASHSEED` 0/1/42/12345).
- **Round 2** re-verified the depth exactness boundary: a 4-edge chain reports `partial=False`, a
  5-edge chain `partial=True`, and a cycle-back graph whose limit is *reached but hides nothing*
  correctly stays `False` where a conservative implementation would false-alarm.

## The finding that mattered: a truncated ranking reported as complete

Measured on a 1,000-node sparse digraph before the fix:

| bounds | partial | non-zero nodes | top-20 vs truth |
|---|---|---|---|
| default | **False** | 500 | 13/20 |
| `max_ranked` lifted | **False** | **848** | 13/20 |
| `max_depth` lifted | True | 500 | 5/20 |
| ground truth | — | 848 | 20/20 |

Two defects, neither surfaced: `MAX_CHAINS=500` capped the published list while `partial` stayed
False (348 scored nodes dropped, run says complete — the `min_columns` false-clean shape again), and
`MAX_CHAIN_DEPTH=4` makes this **depth-bounded** betweenness, not the textbook measure (5/20 overlap
with depth lifted means a different metric, not a noisy one).

**DO NOT REGRESS:** `partial` must be derived from ALL bounds, never set by one. `bounds_hit`,
`ranked_truncated` and `sources_measured` publish what was actually measured. The applied bounds are
echoed, not the module constants — round 1 published `utils.chains`' constants back out, so any
caller passing its own bound published someone else's, and its own test could not see that. The key
is `bounded_betweenness` and the block carries `metric`, so a consumer reading the old name gets a
`KeyError` rather than a wrong number. The live forest exercises none of this (12 non-zero nodes,
far under every cap) — it is pinned offline for that reason.

## Rubber stamps and gaps — five, all closed

1. **S6 (critic):** charging the budget per *node popped* instead of per *edge relaxed* passed all 24
   tests — every bound test used a line graph (out-degree 1) where the schemes coincide. The mutant
   did **6.9x the work reporting `partial: false`**. Now pinned with a K4 complete digraph.
2. **GAP-3 (critic):** deleting the `main.py` wiring **or** the `findings.py` serialisation left
   **4633/4633 passing** — nothing asserted `reach` reached `report.json`.
3. **S1 (critic):** an equal split among predecessors instead of the sigma ratio passed all 24 tests;
   every tied graph in the suite had all predecessors at sigma=1. Now pinned with unequal sigma.
4. **GAP-4 (critic):** `round(..., 6)` and the name map's last-writer-wins both unpinned.
5. **Five render states, not four (orchestrator, after round 2).** Guarding the renderer on
   `not reach.nodes` collapsed *not computed* into *measured an empty graph* and **passed all 4654
   tests**. The code was already right — it renders "no edge between principals", a distinct claim
   from "no route crosses anyone" — but only four states were pinned. Now five.

## Where the builder beat the brief

The brief flagged `OwnsRaw`/`WriteOwnerRaw` (21.8% of graph edges) as the duplication trap. Measured,
the premise was right about the graph and wrong about this input: those relations reach findings only
inside already-collapsed relation SETs, so **zero node pairs carry a separate `X` and `XRaw` edge**.
The real duplication is **39 of 170 heavy edges (23%)**, parallel edges from `adcs_escalation`
emitting four ADCSESC labels for a pair `acl_analysis` also emits. A suffix test keyed on `Raw` would
have missed all 39. Collapsing every parallel edge subsumes both — and is not a filter: a route only
a `*Raw` edge describes survives (pinned).

The builder also diverged on depth deliberately and correctly: `chains`' depth bound shortens a list
of whole results, `reach`'s changes the *value* of every number, so depth must feed `partial` — but
computed exactly, so the live run can honestly say `false` instead of hedging.

## Pre-existing, NOT this wave

`utils/chains.py:399` raises `TypeError: unhashable type: 'list'` on an unhashable `severity_basis`;
reproduced at HEAD from a pristine checkout. Mirrored at `risk.py:130` and `principals.py:73`, and
now reachable through `reach` too since `measure()` calls `tier0_targets()`. Deliberately not fixed
here. **Scheduled separately — fix all three call sites at the source.**
