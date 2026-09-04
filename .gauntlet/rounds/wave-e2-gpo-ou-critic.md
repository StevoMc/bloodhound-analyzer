# Wave E2 — GPO / OU / Container / DnsAdmins detections. Verdicts.

One builder round, one blind critic, orchestrator re-verification + live precision gate. Merged
ff-only -> master `d6b52ba`.

## Blind critic: OVERALL PASS

50 mutations planted, **50 killed**. Base `ce9ab8e` re-measured independently at 3840 tests /
99.73%; the branch at **3955 (+115) / 99.73%**, with miss and partial-branch counts *unchanged* —
so nothing that was covered before became uncovered. The three new and four changed modules are at
**100%**. Pre-existing query Cypher proved byte-identical apart from the wall-clock cutoff.

The critic verified the trap I flagged in the brief was avoided: near-miss cases are pinned
**against the generated statement**, not fed through the handler as mocked rows — the failure mode
recorded in `[[validate-detections-on-live-graph]]`, where a mocked row proves a detection *fires*
but never that it *over-fires*. It re-proved each pin by mutating the Cypher rather than trusting
the assertion text.

## The live precision gate — the number that decided whether these ship

Predicted from an independent census **before** the queries ran, then measured:

| detection | predicted | actual |
|---|---|---|
| `gpo_control` | 0 | **0** |
| `ou_control` | 1 | **1** |
| `dnsadmins_members` | 0 | **0** |

From **6,200 write-ACL edges onto Container nodes**, the run produced **zero bare-Container rows**.
The single finding is the one the census predicted:

```
[high] ou_control
  ORGANIZATION MANAGEMENT@WRAITH.CORP --GenericAll--> MICROSOFT EXCHANGE SECURITY GROUPS@WRAITH.CORP
  basis=container_holds_tier0   tier0_held=2
```

The 278 pre-existing findings byte-identical; 0 credential leaks. Scoping through the Tier-0
*target* set rather than the object's own label is what turned 6,200 candidate edges into 1 finding.

## Both builder judgement calls, ratified

- **`--tier0` suppression count 9 -> 12 is correct.** The count is *derived* from real generated
  Cypher by `_tier0_source_suppressors`, not hand-counted, and all three documentation sites moved
  together.
- **Undirected `GPLink` is right.** BHCE emits GPO -> scope only, so undirected admits nothing
  extra, while a backwards arrow would return zero rows — indistinguishable from dead code.
  Reversal is killed by two tests.

## Defects found, none FAIL-grade

| # | defect | disposition |
|---|---|---|
| L1 | `ou_control.py:48` — the `Contains*1..5` false negative was undocumented, while the sibling module documented its own | **fixed before merge**: the bound now states the six-hop case it misses |
| L2 | `dnsadmins_members` cannot fire unless the graph marks DnsAdmins Tier-0; critic reasoned CE's seed keys on well-known RIDs DnsAdmins lacks, so it would be "permanently silent on a stock CE graph" | **premise measured false, documentation half kept** — see below |
| L3 | the `.name =~` ⇒ `.objectid` backstop is satisfied for `DNSAdminsMembersQuery` by a RETURN column, not a filter | accepted: not load-bearing there, the Tier-0 tag is the backstop |
| L4 | GPLink scope node `x` carries no domain selector, asymmetric with `ou_control` | accepted, recorded |
| L5 | README wrap | cosmetic |
| L6 | `test_registry.py:174` docstring fix sat outside the blast radius | accepted |
| L7 | BHCE tags the Domain node Tier Zero, so any domain-root-linked GPO satisfies `gpo_links_tier0` — the class most likely to produce volume in a large estate (0 here from 228 GPO ACL edges) | **watch item**, carried into baseline.md |

## Orchestrator: L2's premise is wrong, and measuring beat reasoning

The critic's claim was that DnsAdmins has no well-known RID, so CE's default Tier-0 seeding cannot
tag it, so the detection is permanently silent and a live 0 is indistinguishable from working.
Measured against the live graph:

```
DNSADMINS@PHANTOM.CORP   tier0_label=True  system_tag=True  rid=1101
DNSADMINS@GHOST.CORP     tier0_label=True  system_tag=True  rid=1101
DNSADMINS@WRAITH.CORP    tier0_label=True  system_tag=True  rid=1101
```

**3 of 3 are Tier-0 marked, by both the label and `system_tags`.** BHCE does tag DnsAdmins on a
normally collected domain, so the detection is live by default and the "permanently silent"
conclusion does not hold. This is the second time this engagement that a reviewer's root-cause
reasoning was confidently wrong and one live query settled it — the standing lesson in
`[[validate-detections-on-live-graph]]` and `[[reviewer-fixes-need-their-own-measurement]]`.

The *actionable* half of L2 was still real and was kept: the tag is the detection's on-switch, so
a graph where DnsAdmins is untagged yields a zero that reads exactly like a clean result. The
README now says so and names `--tier0 <SID>` as the way to turn it back on.

## Wave D's live gate, completed in this round

Wave D merged before its browser gate had been run. Completed now against a real 397-finding
report in Chrome: executive view renders the grade hero, count-templated narrative and Tier-0
exposure table; the graph draws **131 nodes / 164 edges**; clicking PHANTOM.CORP hid 387 rows and
showed exactly the 10 that name that objectid, with the counter re-syncing to "10 of 397 findings"
via the `bha:graph-filter` event; **zero console messages** across a tracked reload; **zero
absolute URLs** in the document.

The security half was never verified before and is the reason this mattered. A synthetic report
carrying ten hostile AD names (`</script><script>`, `<img onerror>`, `<svg onload>`, `-->` comment
break, an attribute break, OSC/ANSI, quotes/backtick/`${}`, U+2028/2029, a `javascript:` string)
was rendered and loaded:

- **zero `__PWNED_*` globals** — nothing executed;
- exactly **3 script elements** (the `application/json` data block plus the two inlined assets) —
  no injected script, 0 images, 0 extra SVGs, 0 `javascript:` hrefs, 0 inline event handlers;
- `#bha-data` **still parses** — the `</script>` payload did not break out of the JSON block;
- the payloads appear as **literal visible text** in the cells.

Two near-misses of my own, both corrected by measuring rather than reasoning:
- I first read a blank canvas as a shipped defect. The tab was `visibilityState: "hidden"`, so
  `requestAnimationFrame` — which the animated draw path uses — never fired. A foreground tab
  draws normally. The hairball layout in my screenshot has the same cause (`tick()` runs only
  inside that rAF loop), so layout quality is genuinely **unjudged** from a hidden tab, and is
  recorded as unjudged rather than guessed at.
- A `UnicodeEncodeError` on a lone surrogate looked like a rendering bug. It is the **documented**
  behaviour, pinned by `test_unpaired_surrogate_aborts_that_file_and_leaves_no_temp`: abort the
  file rather than write a corrupt report. `encodable()` is applied to `RunMeta` and not to
  `Finding` fields on purpose — argv is decoded with `surrogateescape` and can carry one, Bolt
  cannot, since invalid UTF-8 raises in the driver instead of decoding to a surrogate.

Final: `make check` exit 0, **3955 tests**, coverage **99.73%**.
