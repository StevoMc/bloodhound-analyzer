# Wave 3 - round 2 critic verdict

Branch `test/gauntlet-cli-main` @ `6052886`. Gates all exit 0 (1994 passed, 91.66%,
floor 89). 44 mutants + 1 deliberate control: 32 killed, 12 survived, 1 provably
equivalent. Test name-set diff `01a1392 -> HEAD`: 0 removed, 0 renamed, +27 added.

**VERDICT: CHANGES REQUIRED** - two HIGH findings, both introduced by this wave.

## HIGH 1 - the Neo4j password reaches `report.transcript.txt` in cleartext

`core.py:140-144` and `core.py:327-331` print `self.domain_filter` **unredacted** to
stdout on the no-match path. `main.py:533` captures stdout whenever `txt` is among the
formats, and `utils/reporters/txt_reporter.py:141` writes that capture with
`strip_ansi()` and **no `redact()`**.

**Orchestrator reproduced it live**, passing the real 26-character password as
`--domain` (alphabetic, so legal under the `^[A-Za-z0-9._-]+$` allowlist):

```
report.transcript.txt    *** LEAKS (2 lines) ***
report.txt / md / html / json / csv / meta.json    clean - all render ***
control run, ordinary domain:  0 leaks
master:                        0 leaks   <- introduced by this wave
```

Line 8 is `check_domain_scope` (round 1); line 194 is the `print_summary` EMPTY SCOPE
banner (**round 2**) - round 2 doubled the exposure. `main.py:365` classifies
`domain_filter` as `_USER_INPUT_META_FIELDS` and `main.py:393-400` scrubs it correctly
everywhere else. **Two defences disagree about the same field and the on-disk artefact
wins.** Round 1's 198-case sweep covered fault *text*, not this seam.

Violates `AGENTS.md` ("Never log, print, or write a Neo4j password") and the threat
model's "a credential reaching any artefact". **The most serious defect of the run.**

## HIGH 2 - the scope probe validates the wrong namespace

`core.py:84` asks `MATCH (d:Domain) RETURN d.name`; every query filters on the node
**property** `domain` (`queries/base.py:114`). Different namespaces, differing **in both
directions**. Orchestrator measured:

```
:Domain node names (what the probe checks):
  CHILD.WRAITH.CORP    nodes carrying domain=<that>: 0    <- trust stub, never collected
  REVENANT.CORP        nodes carrying domain=<that>: 0    <- trust stub, never collected
  GHOST.CORP 93   PHANTOM.CORP 485   WRAITH.CORP 913

distinct .domain property values (what queries filter on):
  GHOST.CORP 93   PHANTOM.CORP 485   WRAITH.CORP 913
  phantom.corp   1 node   <- no :Domain node with this name
  wraith.corp    1 node   <- no :Domain node with this name
```

`-d CHILD.WRAITH.CORP` -> **exit 0**, `domain_filter_matched: true`, `complete: true`,
0 findings, and all five formats state *"Domain scope: matched"*. The operator is told
the domain was in scope and clean. **It was never collected.** The converse holds too:
`-d wraith.corp` selects a live node but exits 3 as "no match".

This is the wave's own named failure shape - *a run that reports "no findings" when it
could not look* - on a name the tool's own `--list-domains` prints, correct-case, on the
reference database. **Round 1 was silent here; round 2 replaced silence with a positive,
wrong assurance, which is worse.**

### Orchestrator error, recorded

The orchestrator's own round-2 verification reported `-d CHILD.WRAITH.CORP -> exit 0,
scope_matched=True` and labelled it **"(genuinely clean)"**, presenting it as the control
that proved the fix worked. It is the bug, not the control. That domain is a trust stub
with zero collected objects. **The orchestrator certified the defect as the evidence of
correctness** - the most consequential measurement error of this run, and a direct
argument for the blind critic existing at all.

## MEDIUM - the escaping defences on the four channels round 2 created have no biting test

`csv_reporter.py:134` (**reachable today** - the allowlist permits a leading `-`, so
`--domain=-1-1` lands in `summary.csv`; without `_safe` Excel evaluates it),
`html_reporter.py:889`, `md_reporter.py:94`, `txt_reporter.py:70`. Each defence can be
dropped with 1994 green. The builder fixed exactly this class for the errors channel
last round (M46, M47 both die) and then reproduced it four times on its own new
channels.

## LOW

`core.py:88` - `_domain_name`'s mapping branch is executed, unasserted and load-bearing;
with mapping-shaped driver rows **every** filtered run reports "empty scope" and exits 3
while the queries work. This is the answer to "100% is not tested behaviour" for
`core.py`, at 100% statement *and* branch coverage. Also: `csv_reporter.py:130` (a
CSV-only consumer cannot tell "no filter" from "the reporter stopped writing the row");
`txt_reporter.py:19` (mapping breaks to `""` would fuse two attacker-controlled tokens
into one plausible identifier - correct choice, unpinned); `cli.py:38` `_DEFAULT_TIMEOUT`
changeable to any value; `cli.py:138/162/242` epilog blocks rewritable to nonsense.

## Judged correct, not to be re-litigated

- **`_one_line` is complete** - all 0x110000 code points brute-forced; the set of
  `str.splitlines()` boundaries it misses is **empty**. A no-op on real data: 0 of 2181
  live scalar finding fields contain any break. Forge attack across all ten break code
  points applied to every field simultaneously: 0 forged lines, 0 ESC, 0 C1.
- **Section 5.4's four clauses now each bite independently**, and the M20-pre control
  reproduced exactly: with round-2 assertions reverted the mutant leaves the test green.
- **`--list-domains` parity** holds; LIVE-2/LIVE-3 ordering pinned as *ordering*
  (`ctor.assert_not_called()`), not outcome.
- **The `redaction.py:61` 3-char floor decline is upheld** - blind-replacing a 2-char
  string across attacker-controlled AD names is evidence destruction in the artefact an
  operator uses to prove a finding, and the tool cannot know its server enforces a
  minimum length.
- **The changed assertion is a strengthening**; `kind:"missing"` counts now add up in
  all five formats.
- `md_reporter._esc`'s U+2028 gap is **not this branch's** - this diff neither closes nor
  widens it (`--domain` is allowlisted).
- `main.py:112` masking exit 2 with exit 3 is **judged not a defect**: consistent with
  section 5.3, both facts reach the reports, every mapping stays non-zero, and M38/M39
  pin the ordering.
