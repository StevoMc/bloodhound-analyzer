# Worst-case bounds under hostile input

`bhqc` reads Active Directory data an attacker may control. Object names,
descriptions and SPNs are untrusted input — `AGENTS.md` says so, and every
escaping defence in the tree exists because of it. This document asks the other
half of that question: not *can a hostile value change the meaning of an
output*, but **how much work can a hostile value make this tool (or its server)
do**.

Every surface that walks attacker-controlled data **as of 2026-09-04** is
enumerated in §§1–4; the PDF/Typst path was added after that date and is
analysed in [§6](#6-the-pdftypst-path-measured-2026-09-19).

| Surface | Sites | Verdict |
| --- | --- | --- |
| Server-side regexes (`=~`) | 130 predicates, 34 distinct patterns, 24 of 30 queries | **graph-bounded**; 40 of them quadratic in one property's length |
| Variable-length walks | 10 bounded, 17 unbounded (MemberOf-only) | **graph-bounded**, contract-pinned |
| O(rows) accumulation | 12 sites | 6 **tool-bounded**, 6 **graph-bounded** |
| Client-side regexes over the same data | 10 | 10 **tool-bounded** (linear); one was unbounded and is **fixed in this round** |
| PDF: the `sys_inputs` channel (§6) | 1 | **tool-bounded** — the template is a 57,938-byte constant, hash-pinned at `engine.TEMPLATE_SHA256`; hostile data is a data argument, never interpolated |
| PDF: the Unicode scrubber `render_safe` (§6) | 1 | **graph-bounded**, linear — 86.6% of the code space is denied and the widest respelling is 10 chars |
| PDF: `_cap_field` (§6) | 11 call sites | **graph-bounded** in peak memory, linear at a measured **67.6 bytes per input character**; output is tool-bounded at ≤322 chars |
| PDF: the appendix shrink loop (§6) | 1 | **tool-bounded** — 5 `typst` compiles per document, whatever the graph holds |
| PDF: `typst` compilation itself (§6) | 1 | **not settled** — see §6.5 |

Two labels are used throughout:

* **graph-bounded** — the shape or size of the collected graph limits the work.
  `bhqc` sets no bound of its own; a bigger or nastier graph costs more.
* **tool-bounded** — `bhqc` imposes the limit, so the bound holds whatever the
  graph looks like. Every tool-bounded number below is pinned by
  `tests/test_worst_case_bounds.py`, because a documented bound with no test is
  a comment.

A bound that is neither is a finding. This analysis found one — `redact()` was
quadratic in the longest scheme-character run — and [§4](#4-client-side-regexes-over-the-same-data)
is now the record of it and of its fix, including the two candidate fixes that
were rejected and the third that was rejected *after* the first draft of this
document recommended it.

Measured on 2026-09-04, `master` + `wave-f-tool`, Python 3.12.11 and OpenJDK
25.0.4 (`java.util.regex` is the engine Cypher's `=~` compiles to). **No live
database was available**; every claim that needs one is called out in
[§5](#5-what-this-analysis-could-not-settle-offline).

§§1–5 are that measurement and are not restated. **§6 is a second, later
measurement and says so rather than joining the first**: 2026-09-19,
`fix/residuals-2026-09-19`, Python 3.12, the `typst` binding this project
pins. No live database was available for it either.

---

## 1. Server-side regexes (`=~`)

### What is actually sent

Harvested from the statements the 30 registered queries really issue (not from
a grep of the source, which counts prose): **130 `=~` predicates**, in 24 of the
30 queries, using **34 distinct pattern texts**.

> SUPERSEDED 2026-11-27 (`19f307b`): the 2026-09-04 census was 126 predicates
> in 23 queries, with 36 in the quadratic class across 17 modules. Adopting the
> full `_is_tier0` predicate in `protected_users` (one new site) and
> `tier_zero_sessions` (two) moved those figures to 129 / 24 / 39 across 20
> modules. The historical timings below are left as measured; the headline
> table and the per-query table here are the current harvest.

| Query | Predicates | Query | Predicates |
| --- | ---: | --- | ---: |
| `acl_analysis` | 62 | `ou_control` | 2 |
| `rbcd` | 24 | `tier_zero_reach` | 2 |
| `dcsync` | 8 | `unconstrained_delegation` | 2 |
| `gpo_control` | 4 | `protected_users` | 2 |
| `dnsadmins_members` | 3 | `tier_zero_sessions` | 2 |
| `privilege_escalation` | 4 | `adcs_escalation`, `asrep_roast`, `domain_admins`, | |
| `spn_privileges` | 3 | `dump_smsa_password`, `guest_account`, `krbtgt_password`, | |
| | | `missing_laps`, `read_gmsa_password`, `stale_accounts`, | |
| | | `stats`, `sync_laps_password`, `weak_password_policy` | 1 each |

The six queries that send none: `constrained_delegation`, `laps`,
`sid_history`, `unsupported_os`, `adcs_control`, `adcs_golden_cert`.

> The wave brief said "`=~` appears in **18 query modules** — `constants.py` 8,
> `acl_analysis.py` 6, `rbcd.py` 4, `spn_privileges.py` 3, and eleven more with
> 1-2 each". That counted the **characters `=~` in source files, comments
> included**. Corrected: `constants.py` contributes **2** predicate builders
> (six of its eight hits are prose), `unsupported_os.py` contributes **0** (its
> one hit is a comment describing the regex that `ed23715` *removed*), and the
> operative figure at that measurement was 126 predicates, not 38 source hits — `acl_analysis` alone
> sends 62 because its exclusion clauses are built by joining one predicate per
> noise name.

### The cost class, measured

Cypher's `=~` is a **full match** (`Pattern.matches`, not `find`) on a
**backtracking** engine. The patterns split cleanly into two classes by how many
`.*` they contain:

| Class | Distinct patterns | Predicates sent | Growth |
| --- | ---: | ---: | --- |
| Two `.*` separated by a literal (`.*S-1-5-.*-512`) | 9 | **40** | **quadratic** |
| One `.*` (`.{0,253}S-1-5-.*-516`, `EXCHANGE SERVERS@.*`, `(?i).*(…)$`) | 25 | 90 | linear |

Measured on `java.util.regex`, OpenJDK 25.0.4, against a crafted value made
entirely of the literal the inner walk hunts for (`"S-1-5-" * n`, so every start
position is a live candidate). Each 4× in input length:

| Pattern | 1 k | 4 k | 16 k | 64 k | slope |
| --- | ---: | ---: | ---: | ---: | ---: |
| `PRIVILEGED_RIDS_RE` | 11.2 ms | 23.8 ms | 300 ms | **4 664 ms** | ×15.5 |
| `WELL_KNOWN_SIDS_RE` | 11.0 ms | 17.8 ms | 250 ms | **4 026 ms** | ×16.1 |
| `DOMAIN_ADMIN_RIDS_RE` | 0.6 ms | 8.8 ms | 141 ms | **2 262 ms** | ×16.0 |
| `KRBTGT_RID_RE` | 0.3 ms | 5.3 ms | 85 ms | 1 372 ms | ×16.2 |
| `(?i).*S-1-5-.*-501$` (guest) | 0.3 ms | 5.3 ms | 84 ms | 1 368 ms | ×16.3 |
| `DC_GROUP_SID_RE` (bounded prefix + one `.*`) | <1 ms | 3 ms | 3 ms | **14 ms** | ~linear |
| `WELL_KNOWN_NOISE_SID_RE` (one `.*`) | 0.02 ms | 0.07 ms | 0.26 ms | **1.15 ms** | ×4.4 |

×16 per 4× input is quadratic; ×4 is linear. The ceiling, same pattern and
engine: a **128 000-character `objectid` costs 19.9 s**, and a 256 000-character
one **79.7 s** — *per node, per predicate*. Python's `re` reproduces the same
classification (the pure-Python figures are ~4× cheaper, so the Java numbers
above are the ones that matter).

`DC_GROUP_SID_RE` gained a **bounded** prefix (`.{0,253}`, the DNS name length
cap) in 1.0.2 so domain-prefixed objectids (`CORP.LOCAL-S-1-5-…-516`) match
like every other RID pattern. Re-measured 2026-12-14 (OpenJDK 21, jshell,
best of 3, same crafted input): <1 / 3 / 3 / 14 ms — linear with a ≤253-start
constant factor, where the unbounded `.*S-1-5-.*-516` variant measured
6 / 110 / 1 790 ms at 4 k/16 k/64 k (quadratic). The bounded form keeps this
pattern in the one-`.*` class above without changing its counts.

### Why this is graph-bounded, not tool-bounded

The input is a node property — almost always `objectid`. `bhqc` **never reads
the value before matching it**: the predicate is evaluated server-side, so there
is no point at which the tool could cap the length even if it wanted to. The
only limits are:

* the DC issues SIDs and GUIDs, so a *legitimately collected* `objectid` is
  ~45 characters;
* SharpHound writes whatever it read, and BHCE ingests whatever the JSON holds.
  An attacker who can tamper with a collection file — or who has ingest access —
  chooses this string.

So the bound is the graph's, and the graph's bound is "whatever the ingest
accepted". **This is unbounded in principle and there is no tool-side fix that
does not change detection semantics.**

What limits it in practice:

* **`--query-timeout SECS`** turns the pathology from a hang into one query's
  failure — the server aborts, `utils/neo4j.py` records the rejection, the run
  is `complete=False` and exits **3**. It is the only lever, and it is **off by
  default** (`cli.py`, `default=None`).
* `guest_account` and `krbtgt_password` are the widest exposure: one two-`.*`
  predicate each over **every `:User`**, with no index available (a leading
  `.*` cannot use one). On a graph of *N* users each carrying a crafted
  `objectid`, that is *N* × the per-node cost above.
* The 90 single-`.*` predicates — including all 21 `NAME@.*` noise exclusions —
  are linear and are not part of this class.

**Recommended, deliberately not done here.** Adding
`size(n.objectid) < 128 AND …` in front of each two-`.*` predicate would make
the class O(1)-bounded. It is a *detection*-layer change (it introduces a false
negative for any legitimately long `objectid`), it touches 40 predicates in 20
modules, and it needs a live precision gate. That is its own round, not a
tool-layer bolt-on. Rewriting the patterns to a single `.*` (e.g.
`(?i).*-(512|519|544)` with a separate `STARTS WITH`/`CONTAINS 'S-1-5-'` guard)
is the cheaper variant and has the same requirement: measure it live first.

---

## 2. Variable-length walks

Harvested from every statement every registered query sends: **27 walks, 10
bounded and 17 unbounded**.

**All 17 unbounded walks traverse `MemberOf` only**, and that is a contract, not
an observation: `tests/test_queries_cypher_contract.py`'s
`_KNOWN_NON_MEMBEROF_UNBOUNDED` is `frozenset()` — zero exemptions — and a
future offender has to argue its case there by name.

| Bound | Sites |
| --- | --- |
| `*0..` / `*1..` (unbounded, `MemberOf` only) | `acl_analysis`, `asrep_roast`, `dcsync` ×2, `domain_admins`, `missing_laps`, `privilege_escalation` ×2, `protected_users`, `rbcd`, `spn_privileges` ×2, `stale_accounts`, `stats`, `unconstrained_delegation` ×2, `weak_password_policy` |
| `*1..3` (typed) | `adcs_escalation`, `dnsadmins_members`, `dump_smsa_password`, `laps`, `privilege_escalation`, `read_gmsa_password`, `sync_laps_password`, `tier_zero_reach` |
| `*2..3` (typed) | `privilege_escalation` (the 13-type escalation walk; the `MemberOf*1..3` one is in the row above) |
| `*1..5` (typed) | `ou_control` |

**Verdict: graph-bounded, and the shape is deliberate.**

* `MemberOf`'s transitive closure *is* the semantics — AD group nesting is
  legitimately deep, so an upper hop count would buy a false negative. The
  closure is a DAG in a well-formed directory and is anchored at every site on a
  group-SID or Tier-0 predicate; the wave-B census measured all sixteen at
  ~150 ms combined on the reference forest (seventeen now, with
  `privilege_escalation` §4's existing-da collect in the same shape). A hostile *cyclic* `MemberOf` graph
  is the residual: Neo4j's expander does not revisit a relationship within one
  path, so a cycle cannot produce an infinite walk, but a densely nested group
  hierarchy can still produce exponentially many *paths*. The tool sets no bound
  on it.
* Every non-`MemberOf` walk carries a closed bound. That is the
  `allShortestPaths` lesson: five sites once cost 25.9 s of a 26 s run by
  enumerating node pairs, and the runtime statement lint now **refuses** an
  untyped or unbounded non-`MemberOf` walk before sending it — recording a
  `("lint", …)` failure, `complete=False`, **exit 3**. That refusal is the one
  genuinely *tool-bounded* part of this section, and it protects plugin
  statements too, which no file-glob sweep can see.
* `ou_control`'s `Contains*1..5` documents its own false negative (a Tier-0
  object nested more than five containers deep) in the query.

---

## 3. O(rows) accumulation

| # | Site | Bound | Label |
| --- | --- | --- | --- |
| 1 | `utils/neo4j.py` `run_query` — `[record.values() for record in session.run(…)]` materialises the **entire cursor** before the first handler runs | none by default; `--row-cap N` binds `LIMIT $row_cap` **server-side** at N+1 and records a `capped` failure → `complete=False` → exit 3 | **graph-bounded** by default, tool-bounded only on request |
| 2 | `utils/findings.py` `FindingSink._findings` — every finding of the run, held until the reports are written | none | **graph-bounded** |
| 3 | `queries/acl_analysis.py` `self.sources: dict[str, _SourceControl]`, each with `targets: dict[str, _TargetControl]` and a `relations` list | none on the accumulator; the *output* rolls up at `_BROAD_CONTROL_TARGETS = 25` and records `_BROAD_CONTROL_SAMPLE = 10` target names | **graph-bounded** (this is the query that sees 6 200 container ACEs on the reference forest) |
| 4 | `queries/adcs.py` `_EscalationAccumulator` — `edges`, `techniques`, `targets`, `_seen_edges`, `_seen_hops` | none on the accumulator; `extra['hops']` is sorted and cut at `_MAX_ROLLUP_HOPS = 64` | **graph-bounded** |
| 5 | `utils/chains.py` `stitch` | `MAX_CHAIN_DEPTH = 4`, `MAX_CHAINS = 500`, `MAX_EXPANSIONS = 50 000`; hitting any sets `partial=True` rather than truncating silently | **tool-bounded** |
| 6 | `utils/principals.py` `roll_up` | none; O(findings), one accumulator per distinct source | **graph-bounded** (bounded transitively by #2) |
| 7 | `utils/baseline.py` `load_baseline` / `load_suppressions` | `MAX_BASELINE_BYTES = MAX_SUPPRESS_BYTES = 64 MiB`, `MAX_BASELINE_ENTRIES = MAX_SUPPRESS_ENTRIES = 500 000`, `_MAX_FIELD_CHARS = 256`, `_MAX_PATH_CHARS = 256` | **tool-bounded** |
| 8 | `utils/tui/model.py` | `MAX_TRIAGE_BYTES = 8 MiB` for the sidecar, `MAX_BASELINE_BYTES`/`MAX_BASELINE_ENTRIES` for the report | **tool-bounded** |
| 9 | `RunMeta.tier0_sids` / `owned_sids` | `MAX_META_SIDS = 512` recorded; `*_count` stays the full count and `*_sids_truncated` says so | **tool-bounded** |
| 10 | `queries/base.py` display cap (`--limit`, whose default `_DEFAULT_LIMIT = 50` lives in `cli.py`) | bounds what is **printed**, not what is fetched or recorded: the handler still runs under `muted_stdout()` and the finding still reaches the sink | **tool-bounded, and does not bound memory** |
| 11 | Reporters — `json.dumps`, the HTML page and its embedded graph data all materialise the whole report. `CsvReporter.write` materialises it **twice**: it plans every file's text before creating any of them, then encodes all of them to `bytes` before the first write, so text and bytes are live together. Measured on 20 000 findings across 30 queries writing 9.16 MB over 32 files — 16.6 MB peak after planning, 18.3 MB once every file is also encoded. That is the price of the all-or-nothing set (see the comment in `csv_reporter.py`): an unencodable field must abort before a single file lands, and only encoding up front can decide that | none | **graph-bounded** |
| 12 | `utils/reach.py` `measure` — one Brandes sweep per node over the collapsed pair graph, holding a BFS tree per source | `MAX_CHAIN_DEPTH = 4` bounds each sweep, `MAX_EXPANSIONS = 50 000` bounds all of them together, and `MAX_CHAINS = 500` caps the ranked list (`nodes` keeps the full total). **All three set `partial=True`** and are named in `bounds_hit`: unlike #5, a depth-capped sweep changes the VALUE of every published score rather than shortening a list of whole results — measured, the depth-4 top-20 overlaps the unbounded ranking 5/20 — and a 848-node graph published as 500 rows is a truncation whatever the list is. Parallel edges are collapsed onto their node pair FIRST — measured on the reference forest, 39 of 170 heavy edges and 20 of 52 default edges are parallel, and Brandes counts shortest paths, so an uncollapsed duplicate multiplies its route's credit | **tool-bounded** |

The load-bearing point is #1 and #10 together: **`--limit` is not a fetch
bound.** The only thing that limits how many rows leave the server is
`--row-cap`, and it is off by default. A query returning ten million rows costs
ten million tuples of RAM before any Python of ours runs.

`--row-cap` is also the only one of these that is *honest about hitting its
bound*: a capped run is `complete=False` and exits 3. #5 and #12 set `partial=True`
(#12 additionally names which of its three bounds fired, in `bounds_hit`),
#9 sets `*_sids_truncated`, and #7/#8 raise rather than degrade. #3, #4 and #11
have nothing to hit.

---

## 4. Client-side regexes over the same data

Not in the brief's list, but the same threat model and the same question: these
run in `bhqc`'s own process over strings the graph supplied. Measured with
Python's `re` at 10 k / 40 k / 160 k characters of the worst input each pattern
admits (slope ×4 per 4× = linear, ×16 = quadratic):

| Regex | 160 k | Slope | Label |
| --- | ---: | ---: | --- |
| `utils/reporters/base.py` `_ANSI_RE` (`strip_ansi`) | 2.3 ms | ×4.2 | tool-bounded (linear) |
| `utils/reporters/base.py` `_SAFE_NAME_RE` | 5.1 ms | ×4.6 | tool-bounded |
| `utils/reporters/html_reporter.py` `_C1_RE` | 4.3 ms | ×3.6 | tool-bounded |
| `utils/baseline.py` `INVISIBLE_BREAK_RE` | 4.8 ms | ×4.3 | tool-bounded |
| `utils/baseline.py` `_SURROGATE_RE` | 4.5 ms | ×2.9 | tool-bounded |
| `queries/unsupported_os.py` `_STRIP` | 2.3 ms | ×4.1 | tool-bounded, and additionally input-capped at `_MATCH_CAP = 512` chars — a 5 000 000-character `operatingSystem` normalises in 0.001 s |
| `queries/base.py` `_RELATIONSHIP_DETAIL_RE` | 2.1 ms | ×4.1 | tool-bounded — this is the `[^\[\]]*` form; the `[^\]]*` spelling it replaced measured 6.93 s on 100 k chars |
| `queries/base.py` `_ALL_SHORTEST_PATHS_RE` | 0.7 ms | ×4.0 | tool-bounded |
| `utils/formatting.py` `_CHROME_PREFIX_RE` | 0.008 ms | — | tool-bounded (anchored at `^`) |
| `utils/redaction.py` `_USERINFO_RE` / `_SCHEME_RE` (as first measured) | 14 460 ms | ×16.1 | **neither — was the finding** |
| **`utils/redaction.py` `_USERINFO_RE` / `_SCHEME_RE` (shipped)** | **1.7 ms** | **×4.0** | **tool-bounded (linear)** |

### FIXED: `redact()` was quadratic in the longest scheme-character run

`redact(text)` applied

```python
_USERINFO_RE = re.compile(
    r"(?P<head>[A-Za-z][A-Za-z0-9+.\-]*://[^/?#@:\s]*:)(?P<password>[^/?#\s]*)@"
)
```

to **arbitrary text**, and `main._finalize_run` calls it once on the whole
captured stdout transcript — which is built from AD names, details and SPNs.
`_SCHEME_RE` had the same `[A-Za-z][A-Za-z0-9+.\-]*://` head.

The pathology was the scan, not the class: `re.sub` tries every start position,
and at each one inside a run of `[A-Za-z0-9+.\-]` the quantifier walked to the
end of that run before failing on `://`. Cost was **O(Σ run²)** over the
scheme-character runs in the text.

Measured through the real `redact()`, before and after:

| Input | Size | Before | After |
| --- | ---: | ---: | ---: |
| benign transcript (`[+] User … : ALICE@CORP.LOCAL`) | 1 050 000 chars | 0.008 s | 0.006 s |
| one AD field of the form `a://` + 10 000 safe chars | 10 015 | 0.056 s | 0.11 ms |
| … + 40 000 | 40 015 | 0.900 s | 0.44 ms |
| … + 160 000 | 160 015 | **14.46 s** | **1.66 ms** |
| … + 640 000 | 640 015 | **233.4 s** | **6.73 ms** |
| **50 rows × a 20 000-char hostile name** (inside the default `--limit 50`) | 1 001 000 | **11.32 s** | **11.9 ms** |

Slope per 4× input: ×16.1 before, ×4.0 after — quadratic to linear.

The trigger was a scheme-shaped prefix followed by a long unbroken run of
letters/digits/`+`/`.`/`-`. `sAMAccountName` cannot contain `/`, but
`servicePrincipalName`, `description` and any BHCE-ingested `name` can, and all
three reach the transcript.

**Why it was a finding.** The bound is the tool's to set — nothing about the
graph forces `redact()` to be quadratic — and the tool did not set it.

### The fix, and the three candidates that were rejected

Shipped, in `utils/redaction.py`:

```python
_SCHEME_RE   = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]{0,63}://")
_USERINFO_RE = re.compile(r"(?P<head>[A-Za-z][0-9+.\-]*://[^/?#@:\s]*:)(?P<password>[^/?#\s]*)@")
```

`_USERINFO_RE`'s scheme run **excludes letters**. That is the whole fix, and it
is exactly language-preserving:

* both spellings match the same set of `://` occurrences — if a run contains a
  letter at all it has a *last* letter, and that letter starts a match under the
  new one;
* a match that starts later leaves the skipped prefix untouched, and `redact`
  keeps `head` verbatim, so **the substituted output is byte-identical**;
* each start position now walks only the non-letter tail, and no other start
  position repeats that tail, so the scan is O(n).

`_SCHEME_RE` cannot take the same rewrite — `sanitize_url` and
`has_ambiguous_userinfo` apply it **anchored**, where a match must start at
position 0 — so it takes the bound instead. That is safe here for a reason that
does not hold for `_USERINFO_RE`: `_SCHEME_RE` only ever sees *our own* URL
(argv or `.bhqc.toml`), never AD text, its one `.search()` caller is
`userinfo_password`, and a scheme run past 64 characters is not a URI scheme —
the longest registered scheme is ~35. Its failure direction is `sanitize_url`
withholding the URL, which is already what it does for anything it cannot parse.

Three candidates were measured and rejected rather than applied blind:

1. **Possessive quantifiers** (`[A-Za-z0-9+.\-]*+://`, `[^/?#@:\s]*+:`).
   Language-preserving — 0 differences over the sweep below. But it only moves
   14.6 s → **10.1 s**: it removes the backtracking *within* a start position,
   not the O(n) start positions. Not a fix.
2. **A token-boundary lookbehind** (`(?<![A-Za-z0-9+.\-])` before the scheme).
   That *would* make it linear, and it **changes the language**: `-bolt://…`
   matches today and would stop matching, so a password in a URL preceded by a
   scheme character would silently stop being redacted.
3. **A one-token bound on the run** (`[A-Za-z0-9+.\-]{0,63}`). This is what the
   first draft of this document was corrected *to* recommend, and it is
   **wrong**. It is linear (14.6 s → 12 ms) and it is invisible to any sweep of
   short strings — 0 differences over all 111 000 000 strings of length 6-8, and
   0 over the URL-token product — because a difference needs a scheme run longer
   than 64. Swept over run length × letter position instead, it stops matching
   whenever the run exceeds 64 characters with no letter in its last 64:
   **2 211 of 8 515 run shapes leave the password in the artefact in cleartext**,
   the first at `a` + 64 digits + `://`. Trading a slowdown for a credential leak
   is the wrong direction — the same reason candidate 2 was rejected — and this
   is the module whose whole job is that the credential never escapes.

Candidate 3 is the reason the equivalence evidence below varies *three* axes and
not one. A sweep is only evidence about the property it varies.

**The equivalence evidence**, all in `tests/test_worst_case_bounds.py`:

| Axis | Inputs | Differences vs the pre-fix pattern |
| --- | ---: | ---: |
| Exhaustive, every string of length 6-7 over `aA0+.-:/@ ` | 11 000 000 generated, 18 276 reaching the grammar | 0 |
| A product over URL tokens (scheme × user × password × host × prefix × suffix) | 23 328 | 0 |
| Scheme run length 1-130 × every letter position in it | 8 515 | 0 |
| Randomised free text and multi-URL lines (offline) | 1 000 000 | 0 |

Length **6** and not ≤5, because `X://:@` is the shortest string the grammar can
match: the sweep this document first cited — "579 195 strings of length ≤5" —
compared `[] == []` on every one of its inputs, and a nonsense pattern passed
it. The corpus is now asserted to reach the grammar (13 036 of its 41 604
strings match) and a nonsense pattern is asserted to *fail* it, so the
equivalence claim is not made over an empty comparison.

**What was limiting it in practice.** Nothing in `bhqc`. The process is not
killed, no timeout applies (`--query-timeout` bounds *statements*, not local
work), and the cost was paid after the analysis, while writing reports — so an
operator saw a completed scan hang instead of failing.

The transcript path needs two things together, measured: a `--report` format
**and** a captured stdout, which means `--quiet` or `--report txt`
(`_make_stdout_redirect(quiet=False, capture=False)` is the one combination that
returns `stdout_sink = None`, so a plain `--report json` on a terminal never
reaches it). That is an accident of the code path, not a control. A second,
much smaller path is always live: every log record goes through
`RedactingFormatter` -> `redact()`, so a hostile name inside an exception
message is scanned too. Both are now linear.

---

## 5. What this analysis could not settle offline

No Neo4j was available to this round. These need the live gate:

1. **The real length distribution of `objectid`, `name`, `description` and
   `servicePrincipalName` on the reference forest.** §1's cost is a function of
   that length and nothing here can measure it. What matters is the *maximum*,
   not the mean.
2. **Whether BHCE's ingest bounds any property length.** If it does, §1's
   ceiling drops to that bound and the class stops mattering; if it does not,
   the 79.7 s-per-node figure stands. This is a property of the BHCE ingest
   pipeline, not of `bhqc`.
3. **The real cost of the 17 unbounded `MemberOf` closures on a deeply nested
   directory.** The ~150 ms figure is from the reference forest, whose nesting is
   shallow. A synthetic hostile nesting was not built.
4. **Whether Neo4j's own `db.transaction.timeout` (or `dbms.transaction.timeout`
   on 4.x) is set on the target server.** If it is, §1 is already bounded at that
   value for every operator who never passes `--query-timeout`. `bhqc` cannot
   read the setting and does not report it.
5. **Whether the quadratic §1 patterns are reachable at all on a normally
   collected graph** — i.e. whether any live `objectid` is long enough for the
   quadratic term to dominate the constant. On a 45-character SID it is not; the
   question is what an ingest actually permits.

Items 1, 2 and 5 are one measurement: `MATCH (n) RETURN max(size(n.objectid)),
max(size(n.name)), max(size(n.description))`.

---

## 6. The PDF/Typst path (measured 2026-09-19)

The header of this document has said since 2026-09-04 that this path was not
analysed. It is analysed here. The four surfaces below are every place the
PDF reporter walks attacker-controlled data, and the fifth is what this
analysis could not settle, kept separate from the four it could — because
"could not check" and "checked and found nothing" are different states and
must never share a branch.

Measured on `fix/residuals-2026-09-19`, 2026-09-19, Python 3.12, the pinned
`typst` binding. `tracemalloc` peak, `time.perf_counter`, three input sizes
per alphabet so a slope can be read rather than a point.

### 6.1 The `sys_inputs` channel — **tool-bounded**

`utils/reporters/pdf/engine.py` compiles a template that is a **constant**:
`utils/reporters/assets/report.typ`, 57,938 bytes, whose SHA-256 is pinned at
`engine.TEMPLATE_SHA256`. Hostile data reaches the compiler as
`sys_inputs={"payload": payload}` — a data argument the template reads with
`json.decode`, never text spliced into `.typ` source. The distinction is the
whole bound: Typst is an *evaluator*, so a `#read()` interpolated into source
executes, while the same bytes arriving as a `sys_inputs` value are inert.
The cost of this channel is therefore the cost of the payload's own bytes and
nothing the payload can say changes what is compiled.

### 6.2 The Unicode scrubber `render_safe` — **graph-bounded, linear**

`_DENIED_CATEGORIES` covers **965,098 code points, 86.6% of the code space**
(swept, not estimated), and the widest respelling is **10 characters**
(`<U+100000>`). So the scrubber's output is at most 10x its input and the
expansion factor is a constant, not a function of the input. No backtracking
is involved — it is a per-code-point category lookup — so the work is linear
in the value's length with a bounded constant.

### 6.3 `_cap_field` — **graph-bounded in peak memory; the alphabet is the axis**

The output is tool-bounded: **≤322 characters** at every input size and in
every alphabet measured. The *peak memory while producing it* is not, and it
is here that measuring one input would have given the wrong number.

| alphabet | peak bytes per input character |
| --- | --- |
| ASCII letter, kept as-is | 1.01 |
| CJK U+57DF, kept | 3.00 |
| astral U+1F600, kept | 5.00 |
| DEL U+007F, deleted by `strip_ansi` | 8.45 |
| TAB U+0009, survives to `render_safe` | 66.45 |
| RLO U+202E / unassigned U+0378 / private-use U+E000, respelled | **67.45** |

Measured at N = 10,000 / 100,000 / 1,000,000 characters. The per-character
figure converges from N = 100,000 — at N = 10,000 the constant term still
dominates and every alphabet reads high (ASCII 1.97 against 1.01, CJK 4.83
against 3.00, astral 6.96 against 5.00; re-measured 2026-09-19), so the
linearity claim rests on the upper two points and not on all three. The worst
alphabet costs **67x the best**. An ASCII-only probe reports ~1 byte per
character and an earlier note quoted ~45; the measured worst case is 67.6,
which is why this row is swept over alphabets rather than sampled on one
input. In wall-clock terms 1,000,000 respelled code points cost ~2.0 s and
~66 MB of peak allocation.

The peak does **not** accumulate across the 11 call sites: every one of them
returns a string of ≤322 characters, so the transient is released before the
next field is built and the document's peak is the worst *single* field, not
their sum.

What bounds the input is the graph. A hostile `description` of length L costs
~67·L bytes of transient allocation at the moment it is capped, and `bhqc`
sets no ceiling of its own on a Neo4j string property — the same open question
§5 item 2 raises for the server-side regexes, and the same measurement answers
both.

### 6.4 The appendix shrink loop — **tool-bounded**

`_fit_appendix_budget` halves the per-severity caps until the appendix fits
its page budget. The ladder from `DEFAULT_CAPS` reaches its fixpoint in
**3 rungs**, so a document costs at most **5 `typst` compiles** — one initial,
three trials, one over-budget rebuild — whatever the graph holds. The bound is
`O(log2(max cap))` and is pinned by `tests/test_pdf_shrink_loop.py`
(`captured["calls"] == 5`). The loop cannot be driven deeper by hostile data:
the rungs come from the caps, not from the findings.

### 6.5 What §6 could not settle

1. **`typst`'s own compilation cost as a function of payload size.** Every
   figure above is Python-side. The compiler is a pinned Rust binding and its
   layout cost on a pathological payload — 400 findings each carrying a
   322-character field of respelled code points — was not measured.
2. **Whether any ceiling exists on a Neo4j string property.** §6.3's bound is
   per input character; the maximum L is a property of the BHCE ingest
   pipeline, exactly as in §5 item 2, and the same one-line `MATCH` answers it.
