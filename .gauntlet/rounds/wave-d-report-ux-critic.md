
## Browser verification (orchestrator, real Chrome, merged master `965db18`)

The blind critic could not run a browser and asked specifically that D-1 and D-4 be re-tested there.
Done, against a report generated from merged master and served over loopback.

**Root cause of the earlier failures, corrected:** it was **not** a site-permission block, which is what I
first reported. **Two Chrome browsers were connected to the account** (Linux + Windows) with none selected
for the session, so the navigations were not reaching this machine — which is exactly why its HTTP server
logged zero requests while `curl` to the same URL returned 200. Selecting the Linux browser fixed it
outright. Chrome had also been restarted in between, invalidating the tab ids.

| check | result |
|---|---|
| report renders | risk hero **F (95/100)**, 292 risk units, 39 reaching Tier-0; 31/130/24/109/103 across 21 queries; run status complete 25/25 |
| attack graph | **131 nodes / 164 edges** drawn, 131 `<g class='node'>`, 164 circles, 1 canvas, Tier-0 ring + owned-square legend |
| **D-1 click-to-filter on a MIDDLE hop** | clicked the middle node of a 3-hop chain (`…-514`): visible rows **397 -> 2**, 395 `graph-hidden`, and **every surviving row names that node**. Detail line correct. "Clear selection" restored 397. This is the exact shape that was broken. |
| **D-5 counters honour the graph filter** | badge went `397 findings` -> **`2 of 397 findings`** |
| **D-4 view coherence** | toggling to Executive sets `data-view=exec`, **2/2 exec panels visible, 0/24 analyst panels visible**; the graph is analyst-only, so the click has a visible effect in the view it lives in |
| narrative is counts-only | "This run recorded 397 finding(s): 31 critical, 130 high…" — no AD name interpolated into prose |
| console | **zero messages** on load and after graph interaction, including after a full reload |

Residual, unchanged from the static check: **1 of 131 drawn nodes is not named by any row** — a bare
domain SID appearing as a chain terminal. Recorded, not blocking.
