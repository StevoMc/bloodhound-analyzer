# Wave C — path shape, chains, principal rollup, remediation. Verdicts.

Three builder rounds (round 1 killed mid-task by a rate limit, resumed in place), one blind critic,
orchestrator re-verification + live gate. Merged ff-only -> master `fd066b0`.

## The property that mattered most: PASS, proved by execution

The critic extracted base `5510ea3` **read-only** (`git archive`, never `checkout`) and ran the same
canonical graph facts through the OLD and NEW handlers in separate processes: **48 findings, fingerprint
sets byte-identical, all four basis keys equal**, across multi-hop fixtures and a corpus including a
duplicate display name, a `None` SID, a non-`str` SID and a name-colliding SID. This is load-bearing: the
previous wave ships a differ, so a moved fingerprint would report phantom new/fixed findings forever.

It also cleared a trap nobody had named: `read_secret`'s old `row[7] if len(row) > 7` label guess would
have started feeding `hop_index` to the reader-tier classifier once every row grew past 7 columns.

## Blind critic: OVERALL FAIL -> round 2 fixed all eight

| # | defect | severity |
|---|---|---|
| D1 | **10 escaping tests vacuous** for AD-derived fields in the new sections — the code was correct, the tests could not fail | blocking |
| D2 | **no projection pin on any of the 3 `read_secret` statements** — a silent false-clean | blocking |
| D3 | the module-default `MAX_EXPANSIONS` was untested (raising it to 10^12 survived the suite) | med |
| D4 | `min_columns` never cross-checked against real RETURN arity for the wave's modules | med |
| D5 | `remediation.py` docstring overclaimed (`+` concatenation was unpinned) | low |
| D6 | coverage 99.75% -> 99.57%, `queries/adcs.py:210` newly missed in a file that was at 100% | low |
| D7 | `extra['hops']` order non-deterministic — churns run-over-run diffs now that `--diff` exists | low |
| D8 | README said "queries that ran"; the code passes queries that **produced findings** (20 of 25) | low |

> SUPERSEDED 2026-11-27 (`11002b8`): the registry holds **30** queries, and the
> README now says the block is restricted to the queries that *produced findings*
> (30 of 30 on the sample it quotes). The 20-of-25 figure above is the captured
> finding from wave C and is left as measured; the **rule** — findings, not
> queries that ran — is unchanged.

**D2 was the serious one.** Measured: with one RETURN column dropped, `min_columns` exceeds the arity, so
`process_rows` **skips every row** -> `findings=0, rows_failed=0, failures=[], complete=true, exit 0` on
gMSA / SyncLAPS / DumpSMSA. The identical class had just been closed for `rbcd` one file away.

**D7 is a cross-wave interaction worth remembering:** the ADCS rollup kept the first 64 hops in row order
from a statement with no `ORDER BY`. Harmless before Wave B; once `--diff`/`--baseline` shipped it
manufactures phantom churn in an analysis block. Now sorted before truncation and pinned.

Round 2 fixed all eight, each mutation-proved (30+ mutations, all biting), and disclosed that D4's fix
covered **two sites beyond the brief** (`ADCSControlQuery`, `rbcd.py:163`) — the same silent-false-clean
surface on critical queries. Coverage recovered to **99.69%**.

## Orchestrator

- Re-proved both blocking fixes with **different mutations than the builder used** (dropped `endNode`
  where it dropped `startNode`; raised the bound to 9M where it used 10^12). Both bite; `make check` exit 0.
- **A correction to my own brief.** The critic asked me to reconcile the facts file's "rbcd has 1/2/3-hop
  paths" against the shipped single-hop pattern at `rbcd.py:156,189`. It is right: that depth distribution
  came from my **unconstrained probe** (`*1..3`), not from the shipped query. The error was in the brief I
  wrote, not in the code. Recorded so the next reader does not inherit it.
- I also mis-read two live-gate fields as defects (`src=None`, `chains=None`) — my extraction used the
  wrong key names; the real ones are `source_objectid`/`terminal_objectid`. No defect.
- **Live gate** (BHCE reference forest, read-only): fingerprints **byte-identical** to master across
  default / heavy / scoped / unknown-domain (278 / 397 / 196 / 0); exit codes unchanged (0/0/0/3);
  **106 chains, `partial: false`**, hop distribution `{1: 94, 2: 10, 3: 2}` — genuine multi-hop present and
  the enumerator completed within bounds; 58 principals (50 reaching Tier-0, vs `tier_zero_reach`'s own 18,
  expected since chains stitch across queries); **21 of 21** queries with findings resolve a remediation
  entry; 0 credential leaks.

Final: `make check` exit 0, **3543 tests** (3392 -> 3543), coverage **99.69%**.

## Note

The reference forest **cannot** prove this wave: 3 of the 4 probed sites carry only 1-hop paths, so
`hop_index` is always 0 and `path_length` always 1 there. Multi-hop correctness rests on synthetic
fixtures in `tests/test_path_shape.py` — including one that reconstructs the dropped `path_ids` column
from the ordered hop endpoints, i.e. it tests the *justification* for dropping it rather than asserting it.
