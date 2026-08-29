# Wave 1 · reporters · Round 4 · Agent 1 verdict: CHANGES REQUIRED

Narrow delta review `131e207..f7988b1`. All seven gates exit 0; **681 passed**
(675 + the six parametrisations of one new test, no test lost); 76.50%;
`utils/reporters` **449 stmts / 132 branches, 0 missed, 100%**. The 451→449 drop
was confirmed with coverage's own `PythonParser` to be exactly the two removed
module-level constants in `base.py`, the only module the delta touches.

## Invariant 1 — NO SURVIVAL: holds. The seam is closed.

- **Exhaustive over every 3-codepoint Latin-1 string — 16,777,216 samples, 0 live
  delimiters.**
- Exhaustive L≤3 (33,824) + L=4 (104,976) + L=5 (537,824) + 500,000 fuzz =
  **1,176,624 samples: 0 survival failures, 0 idempotence failures**.
- BMP sweep: exactly **34** codepoints removed alone — unchanged from round 2.
- **38 named vectors, 0 live delimiters**: CSI with private/colon/intermediate
  params; 8-bit CSI; OSC by BEL, `\x1b\\` and `\x9c` in both introducer forms;
  DCS/APC/PM/SOS; unterminated introducers; ESC as final byte; ESC split across a
  field boundary; `ESC LF/CR/ESC [2J`; C1-as-UTF-8; RIS; charset designation;
  DECALN; OSC 52; nested OSC.
- **Differential vs the round-3 regex, 787,632 samples:** 11,994 behavioural
  differences and in **0** of them does round 4 retain a delimiter round 3 removed.
  Round-4 output is always a superset. Round 3's body class contained no ESC/BEL/C1
  by construction, so the newly-retained bytes cannot be delimiters.

**Mutation of the delta — 4/4 claimed kills confirmed:** revert to round 3 (14
failures) · re-arm a spanning alternative with an unbounded body (64) · drop
`r"|[\x07\x80-\x9f]"` · drop `r"|\x1b[\s\S]?"`. The author's **equivalent-mutant
claim for `r"|\x1b[@-Z\\-_]"` is verified, not accepted** — 17.2M samples, 0
divergences. (The comment at `base.py:39-41` credits that alternative with removing
`"\x1b]"`; it never does, `[\s\S]?` reaches it first. Cosmetic.)

## Invariant 2 — NO DELETION: holds for the delta, **fails for the artifact set**

Byte-level bound confirmed: every deleted span is a well-formed ECMA-48 sequence —
**0 non-conformant deleted spans over 200,000 fuzz strings**. The orchestrator's
5-char measurement is confirmed in mechanism (a valid CSI parameter/intermediate run
plus a final byte); the true bound into following text is
`len(longest prefix matching ^[0-?]*[ -/]*[@-~])`, measured 1–3 chars against real
report layouts.

End to end, **18 wrapper vectors × 4 field sentinels × 9 artifacts**: 0 survival
violations, 0 deletion violations except a lone ESC eating exactly 1 character — the
legitimate 2-byte escape. Both invariants hold simultaneously *for the delta*. The
new e2e test is non-vacuous (tbody 1071 chars, `#bha-data` 312 chars).

**But the invariant as stated is violated by three call sites that concatenate
independent values BEFORE a single strip.** Not by the OSC span — by the CSI
alternative eating across a join boundary. **Pre-existing at `131e207`** (the round-3
regex produces byte-identical output) and **absent on `master`** (`48d5d28` used
`\x1b\[[0-9;]*[A-Za-z]`, which cannot match `, O`). Introduced earlier in this wave
when the CSI alternative was widened to full ECMA-48 form. **Not a round-4 regression.**

## HIGH 1 — `csv_reporter.py:68` and `md_reporter.py:135`: joining flags before stripping deletes the `OWNED` evidence marker from three artifacts

Both strip the *joined* string — `_safe(", ".join(f.flags))`, `_esc(', '.join(f.flags))`.
`txt_reporter.py:21` and `html_reporter.py:700` correctly strip each flag individually.

Reachability is complete and attacker-controlled:
- `queries/missing_laps.py:32-41` returns `c.operatingsystem` with **no constraint on
  that attribute** (only `haslaps=FALSE`, `enabled=TRUE`, `name CONTAINS '.'`).
- `queries/missing_laps.py:61` `flags.append(str(os_name))`; `:63` `flags.append("OWNED")`
  immediately after.
- **A computer account writes its own `operatingSystem`; SharpHound collects it
  verbatim.** Exactly the repo's stated threat model.

With `operatingsystem = "Windows 10\x1b["`, `base.py:46` matches `\x1b[` + `, O`
(no params; intermediates `,` 0x2C and SP 0x20; final `O` 0x4F — a syntactically
valid CSI). Executed end to end:

```
report.txt                 OWNED present   'flags=[ACTIVE, Windows 10, OWNED]'
findings.csv               OWNED ABSENT    "ACTIVE, Windows 10WNED"
findings/missing_laps.csv  OWNED ABSENT    "ACTIVE, Windows 10WNED"
report.md                  OWNED ABSENT    | ACTIVE, Windows 10WNED |
report.json                OWNED present
report.html                OWNED present
```

An analyst grepping the CSV deliverable for `OWNED` **misses an already-compromised
host**, and the six artifacts disagree. Same silent-evidence-loss class the round-2
orchestrator ruling rated HIGH. The new e2e test cannot catch it — it leaves
`flags=()`. Fix: strip per element, as TXT and HTML already do.
`queries/unsupported_os.py:54` has the identical shape but is not reachable today
(its Cypher `=~` forces the value to end with the OS token).

## MEDIUM 1 — `html_reporter.py:972` with `_search_blob` at `:724-735`: a trailing `\x1b[` hides a row from the HTML report's own search

`_search_blob` joins nine fields with `" "` — 0x20, a CSI **intermediate** byte — and
strips the whole blob once. With `title="Kerberoastable\x1b["`, `source="WS01.CORP.LOCAL"`:

```
data-search = 'q critical kerberoastables01.corp.local dc01.corp.local corp d owned'
```

The ` w` is gone. The Source cell still renders `WS01.CORP.LOCAL`, but an analyst
typing `ws01` gets no match, `filterRows` adds `.hidden`, and Copy JSON then correctly
omits it. Same root cause, same one-line fix. Bound 2 chars.

The transcript path `txt_reporter.py:78` is bounded to 1–2 chars against the real
print layout — cosmetic, no evidence lost. `html_reporter.py:977` joins with `\x1f`,
neither a parameter nor an intermediate byte, so the finding key **cannot** be eaten
across a boundary. Confirmed safe.

## The two inverted tests — both correct, nothing lost
`:1748` `== "ApayloadB"` replaces `== "AB"`: an OSC string is interpreted only because
of its introducer; with it gone the payload is inert and the terminator is removed
independently. Exact equality against a control-free string retains the regression
half by construction. `:1821-1836` replaces `== "host"`/`"title"`/`"link"` with the
body-preserving forms **and adds an explicit loop** asserting no ESC/BEL/C1 in each
result — the regression half is now asserted directly instead of implied.
**Strictly stronger than what it replaced.** `:1732` is a rename + docstring rewrite
only; body and all 36 parametrisations byte-identical.

## Collateral edits — both forced, both correct
`:347` `"\x9d0;pwned\x9ctitle"` → `"0;pwnedtitle"`; the "no C1 survives" loop below is
unchanged. `:1433` dropped two prefixes from the "fully removed" list — **the CSV
formula-injection guarantee still holds by a different, equally sound mechanism**:
after stripping, the cell leads with the inert OSC body so `text[0]` is `0`, Excel
treats it as text, and no `'` is needed. Verified exhaustive+fuzz: **1,844,760
samples, 0 violations**, including empty-body OSC (`\x1b]\x07=…` → `'=…`, correctly
prefixed).

### LOW 1 — `:1428-1433`: the replacement property is unasserted
The prefixes were deleted rather than re-aimed. Nothing asserts the *new* correct
behaviour (`_safe("\x1b]0;title\x07=1+1") == "0;title=1+1"`, no quote). A future change
restoring body-consumption would not be noticed here.

## The two JS pins bite; **8** other JS mutants survive, not 5
Confirmed in real jsdom: `tbody tr:not(.hidden)` → `tbody tr` copies **5** while 1 row
is visible, toast reads plain `"Copied 5 finding(s)"` — silent over-copy, the shortfall
toast cannot catch it. `want.add(Number(i))` → `want.add(i)` copies **0**, toast reads
`"Copied 0 of 1"`. Both KILLED by the new pins; `data-finding-index` → `'0'` also
killed, so round 2's positional fix still bites. Survivors (8, pre-existing, unpinned
by design) include the consequential `got === visibleRows.length` → `true`, which
leaves round 2's "never report a short copy as a plain success" pinned only by a
string literal, not by the branch that selects it.

### LOW 2 — `:1651` comment
"both are silent evidence errors" is wrong for the second mutant — the `Number()` one
is caught loudly by the shortfall toast. Comment only; assertions correct.

## Nothing else regressed — 17 mutants, 17 killed
CSV strip-before-lead ordering · `json_safe` at all five sites · `html_esc` ANSI strip ·
severity attributes · `_safe_json` `<`-escape, C1 substitution and U+2028 · the five
Markdown escapes · the every-component symlink guard · atomic writes · the positional
index attribute. Round-3 rulings unchanged and not worsened; the two stale docstring
line references corrected this round verified accurate.

## Anti-gaming — clean
Zero diff lines vs `131e207` in `pyproject.toml`, `conftest.py`, `utils/findings.py`,
`queries/`, `utils/timestamp.py`, `utils/neo4j.py`, `uv.lock`, `Makefile`, `.github/`.
No dependency, no `skip`/`xfail`/`pragma`. Four `# type: ignore`, each with a reason —
the same four as round 2. Floor unchanged at 74. Worktree SHA-asserted pristine before
and after every one of 27 mutants.

VERDICT: CHANGES REQUIRED
