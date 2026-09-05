# Wave K — `--exploit-commands`: merge gate

Five build rounds, six reviews, one merge gate. Verdict **MERGE**, committed on `wave-k-commands`,
not merged to master and not pushed.

The feature: an opt-in flag that attaches a per-finding list of ready-to-run exploit commands to
`Finding.extra["exploit_commands"]`. It is a **shell-injection sink built out of attacker-controlled
AD names**, so the whole wave is about the safety property rather than about the commands.

Everything in the "gate re-measured" column below was reproduced by the merge gate from scratch, in
copies under `/home/kali/.claude/jobs/7c0049b1/tmp/GATE1/`, against the live reference forest
(census pinned at 1520 nodes / 16663 rels). Everything else is an earlier round's record carried in
the code and is labelled as such.

---

## G1 — the anomaly: the test count went DOWN, 5450 -> 5375

Round 5 reported 75 *fewer* tests than round 4 in a round that mostly added pins. A test that stops
being **collected** looks like a green suite while pinning nothing, so this was resolved by evidence
before anything else was looked at.

**Round 4's tree was reconstructed** (no `git stash`; the work was uncommitted) from the round-5
`.bak` files in the job tmp plus `git show e518f2c:` for the two files round 5 touched without
taking a backup (`utils/findings.py`, `utils/reporters/md_reporter.py`). The reconstruction is
validated by an independent datum: it collects **5450** and runs **5450 passed, 0 failed, 0 skipped,
0 xfailed** — exactly round 4's reported number.

| | round 4 | current |
|---|---|---|
| collected | 5450 | 5375 |
| passed | 5450 | 5375 |
| skipped / xfailed / errors | 0 / 0 / 0 | 0 / 0 / 0 |
| collected **files** | 72 | 72 (identical set) |
| `skip`/`skipif`/`xfail`/`importorskip` markers | md5 `266cea75…` | md5 `266cea75…` (byte-identical) |

**Id-set diff: 23 added, 98 removed, net −75.** The arithmetic reconciles exactly.

### Classification of all 98 disappeared ids

| n | class | id | why |
|---|---|---|---|
| 96 | **(a)** parameter gone | `test_the_hostile_corpus_survives_shlex_round_trip[sync_laps_password-*]` | the sweep is parametrised query × slot × payload over `EXPLOIT_COMMANDS`; round 5 removed the `sync_laps_password` entry. 5 entries × 96 = 480 -> 4 × 96 = 384. Every one of the 96 removed ids begins `[sync_laps_password-`; 0 do not. |
| 1 | **(a)** parameter gone | `test_every_slot_sits_inside_single_quotes[sync_laps_password-0]` | same parameter. 6 templates -> 5. |
| 1 | **(c)** renamed + strengthened | `test_the_readme_does_not_call_argument_injection_the_only_gap_in_quoting` -> `test_both_documents_count_the_gaps_in_quoting_the_same_way` | see below |
| **0** | **(b)** deleted outright | — | none |
| **0** | **(d)** stopped being collected | — | none. File set identical, marker set byte-identical, zero collection errors. |

### The one rename is a strict strengthening, not a weakening

The round-4 test asserted two literals against the README only:

```python
assert "the one attack quoting cannot answer" not in text
assert "the two attacks quoting cannot answer" in text
```

Round 5 discovered a **third** gap quoting cannot answer (`_TARGET_FIELDS`, the `@` defect), which
made the second assertion false — the test had to change or fail. Its replacement derives the count
from `_QUOTING_GAPS`, asserts it in **both** the README and the module docstring, asserts every gap
constant's name in the module and every gap's phrase in the README, and forbids **both** superseded
wordings. The old property is a proper subset.

### No property was left unpinned by the 97 parametrised removals

They exercised the `_READ_LAPS` template, which no longer exists. Slot coverage is unchanged:
`target_sid` was covered by `sync_laps_password` **and** `read_gmsa_password`; only the former went.

| slot | round 4 | current |
|---|---|---|
| `domain` | asrep_roast, dcsync, read_gmsa_password, spn_privileges, sync_laps_password | asrep_roast, dcsync, read_gmsa_password, spn_privileges |
| `account` | asrep_roast, dcsync, spn_privileges | unchanged |
| `target_sid` | read_gmsa_password, sync_laps_password | read_gmsa_password |

The removal itself is forced to be a decision, not a silent drop: the registry sweep runs in **both**
directions (`test_every_catalogue_key_names_a_registered_query`,
`test_every_registered_query_is_either_catalogued_or_explicitly_declined`), so a query that fell out
of `EXPLOIT_COMMANDS` without landing in `NO_EXPLOIT_COMMAND` fails.

**G1: CLEAN.**

---

## G2 — the five stop conditions, re-measured

Every mutation below asserts the anchor is present **and unique**, hashes the file before and after,
asserts the hash moved, restores, and asserts the hash moved back. A mutation that did not apply
reads as survived; that is what the hashing is for.

### 1. The content pin fails under six template mutations, passes unmutated — PASS

`test_each_catalogue_entry_renders_exactly_the_command_it_is_meant_to` (4 params) +
`test_the_content_pin_covers_every_catalogue_entry_and_every_template`.

| mutation | pin |
|---|---|
| control, unmutated | 5 passed |
| `_ASREP_ROAST` `-format hashcat` -> `john` | FAIL |
| `_KERBEROAST` `impacket-GetUserSPNs` -> `…2` | FAIL |
| `_DCSYNC_NTDS` `-outputfile '{domain}-ntds'` -> `-dump` | FAIL |
| `_DCSYNC_KRBTGT` `krbtgt` -> `KRBTGT` | FAIL |
| `_READ_GMSA` `--attr msDS-ManagedPassword` -> `…X` | FAIL |
| `_READ_GMSA` `-u OPERATOR_USER` dropped | FAIL |
| control, restored (sha back to `1d1ae55c55d1`) | 5 passed |

*(The reviewer's "six" was set when the catalogue held six templates. It now holds five, so this is
one mutation per template plus a second on `_READ_GMSA`.)*

### 2. `commands_for("dcsync", source="A@X.CORP", domain="Y.CORP")` — PASS

The B1 fix reverted surgically in a copy (the `realm = _realm(source)` provenance clause removed and
the domain slot returned to `_domain(domain)`; sha `1d1ae55c` -> `c9fbd244` -> restored).

```
AFTER  (shipped)  -> ()                                          realm pins: 3 passed
BEFORE (reverted) -> ("impacket-secretsdump -just-dc -outputfile 'Y.CORP-ntds' "
                       "'Y.CORP/A:ACCOUNT_PASSWORD@DC_HOST'",
                      "impacket-secretsdump -just-dc-user krbtgt "
                       "'Y.CORP/A:ACCOUNT_PASSWORD@DC_HOST'")   realm pins: 2 failed, 1 passed
```

An account from `X.CORP` authenticating into `Y.CORP`. Confirmed live.

### 3. Both rewritten anti-blindness controls fail when their real check is neutered — PASS

Neutering a real check makes its **pin** pass vacuously; the **control** must fail. That is the
property.

| real check neutered with `assert True` | pin | control |
|---|---|---|
| `_assert_no_f_string` | PASS (vacuous) | **FAIL** |
| `_assert_one_interpolation_inside_fill` | PASS (vacuous) | **FAIL** |
| `_assert_slots_are_quoted` | PASS (vacuous, 5 params) | **FAIL** |

And the defect these replaced is **reproduced on the reconstructed round-4 tree** — the same three
neuterings there give `real=PASS ctrl=PASS` in all three cases. The round-4 controls re-walked their
own hostile ASTs with their own `isinstance` checks (which proves the `ast` module works) and
re-implemented the quote-parity arithmetic inline. They could not fail for the reason they existed.

### 4. Flag-off output byte-identical to `e518f2c` — PASS

Four trees, two profiles (`default` = 31 files, `--heavy` = 32), `-r all`, same live forest.
`M` = `git archive e518f2c`; `S` = shipped; `Son` = shipped with `--exploit-commands`; `S1b` =
shipped with one byte changed (`"## Run metadata"` -> `"## Run metadatA"` in `md_reporter.py`,
verified: file length unchanged, `cmp -l` reports exactly 1 differing byte).

Normaliser blanks **only** wall-clock: `\d+\.\d+`, `\d+ ms`, ISO-8601.

| | default | heavy |
|---|---|---|
| **GATE** flag OFF == `e518f2c` | raw 6, **normalised 0** | raw 6, **normalised 0** |
| CTRL a flag ON != `e518f2c` | normalised **10** | normalised **10** |
| CTRL a' flag ON != flag OFF | normalised **10** | normalised **10** |
| CTRL b 1-byte edit != `e518f2c` | normalised **1** (`report.md`) | normalised **1** |
| CTRL b' 1-byte edit != flag OFF | normalised **1** | normalised **1** |

The 6 raw differences on the GATE row were inspected line by line: every one is a
`duration_seconds` / `Duration` / per-query timing value. Nothing else.

### 5. `uv run make check` — PASS, **exit 0**

`ruff check` (All checks passed) · `ruff format --check` · `mypy .` (144 files) ·
`mypy --strict api.py cli.py core.py main.py queries utils` (69 files) ·
`xenon --max-absolute C --max-modules B --max-average A` · `pytest --cov`:
**5375 passed**, coverage **99.78%** against a 97% floor.

### Live yield (so a silent drop to zero is visible)

**11 commands across 4 queries, 10 findings** — identical on both profiles.
`asrep_roast` 1, `dcsync` 2, `spn_privileges` 2, `read_gmsa_password` 6. `meta.exploit_commands`
is `true` when armed and **absent** when not. With the flag off the string `exploit_commands`
appears **0 times** in `report.json`.

Paste fidelity re-measured on the real files, not in memory: all **11/11** commands appear verbatim
in `report.json`, `findings.csv` and `report.txt` (the three the README marks **Paste source.**);
`report.sarif` and `report.transcript.txt` carry **0 occurrences of any command fragment** — absent,
not mangled. `repr(command) == '"' + command + '"'` holds for all 11.

---

## G3 — the builder's three corrections to the reviewer's brief

### 1. `impacket-GetNPUsers` is a deb artifact, not a pip entry point — **CONFIRMED**

- `dpkg -S /usr/bin/impacket-GetNPUsers` -> **`impacket-scripts`** (v1.10), 61 such wrappers.
- impacket's own `/usr/lib/python3/dist-packages/impacket-0.14.0.dev0.egg-info/` contains
  `dependency_links.txt`, `PKG-INFO`, `requires.txt`, `top_level.txt` — **no `entry_points.txt`**.
  A pip install therefore declares no console scripts.
- On this box: `GetNPUsers.py`, `GetUserSPNs.py`, `secretsdump.py` all **NOTFOUND**;
  `impacket-GetNPUsers`, `impacket-GetUserSPNs`, `impacket-secretsdump` all resolve to `/usr/bin/`.
- `/usr/bin/bloodyad` is the deb symlink (`bloodyad 2.5.4-0kali6`); **`/usr/bin/bloodyAD` does not
  exist**. The capital spelling resolves only from `/home/kali/.local/bin` — a non-default
  `pip --user` install, exactly as the code comment claims. The templates use lowercase `bloodyad`.
- The README states the assumption (line 545 ff.), tables the two other layouts, and gives the
  reason the name is not resolved at render time (report content would depend on the writing
  machine's `PATH`, so two operators would get different `report.json` from one graph).

Version provenance also checks out and is **not** the discrepancy it first appears: the docstring
cites `0.13.0+git20251120, Kali`, which is the **`python3-impacket` package version**
(`0.13.0+git20251120-9c2d8b6-0kali1`); the `0.14.0.dev0` in the egg-info and `version.BANNER` is the
upstream master dev string inside that snapshot. Citing the package version is the right provenance
for a Kali box.

### 2. `@` is wrong under `parse_target`, correct under `parse_credentials` — **CONFIRMED**

Both regexes quoted in the module docstring match the installed source **verbatim**:
`target_regex = (?:(?:([^/@:]*)/)?([^@:]*)(?::([^@]*))?@)?(.*)` and
`credential_regex = (?:(?:([^/:]*)/)?([^:]*)(?::(.*))?)?`.

| argument | grammar | username recovered |
|---|---|---|
| `CORP.LOCAL/SVC:ACCOUNT_PASSWORD@DC_HOST` | `parse_target` | `SVC` (correct) |
| `CORP.LOCAL/SVC@EVIL.TLD:ACCOUNT_PASSWORD@DC_HOST` | `parse_target` | **`SVC`** — the finding names `SVC@EVIL.TLD` |
| `CORP.LOCAL/SVC@EVIL.TLD` | `parse_credentials` | `SVC@EVIL.TLD` (correct) |
| `CORP.LOCAL/S:VC…` | both | `S` — wrong under both, AD-illegal |
| `CORP.LOCAL/S/VC…` | both | `S/VC` — correct under both today, AD-illegal |

The `if '@' in remote_name:` repair branch **is** present in the installed `parse_target` — it
repairs an `@` in the *password*, not in the username, whose `([^@:]*)` still stops at the first
`@`. So the reviewer's second brief example was indeed refuted by it and the *first* defect survives.

Cost of refusing `@` / `/` / `:` in the account head: **0 of 1,211** distinct live principal names.
0 of the 342 `SAM@DOMAIN`-shaped names carry any of the three before the last `@`.

### 3. Projecting `u.objectid` into `laps`'s extra moves every LAPS fingerprint — **CONFIRMED**

Implemented in a copy (project `u.objectid` as an 11th column, `min_columns` 10 -> 11,
`"target_objectid": row[10]` added to `extra`), then run with the flag **off** against `e518f2c`:

- fingerprints: `laps` is the **only** query whose set moves; **1 of 1** baseline findings moved,
  0 unchanged. It is 100% by construction, not by sample — `Finding.fingerprint` falls back to the
  display name for `tgt_id` when `extra['target_objectid']` is absent, so supplying it moves every
  row.
- **stop condition 4 breaks**: 7 files differ from `e518f2c` with the flag off —
  `findings.csv`, `findings/laps.csv`, `report.html`, `report.json`, `report.md`, `report.sarif`,
  `report.txt`.

**One correction to the reviewer's framing.** This is why `_READ_LAPS` was not **remapped onto
`laps`**. It is not why it was **removed from `sync_laps_password`** — that was an independent
correctness defect: `SyncLAPSPassword` is a DirSync right whose destination BHCE documents as the
**domain**, and the `bloodyAD … ms-Mcs-AdmPwd` line belongs to `ReadLAPSPassword`, whose destination
is the **computer**. A DirSync-rights holder gets nothing back from that plain LDAP read. Two
separate reasons, both recorded in `NO_EXPLOIT_COMMAND`. *(Caveat: the multi-hop half of the `laps`
reason — hop endpoints are not the path target on a 2- or 3-hop row — is structural to the query's
`*1..3` shape and is **not** exercised live: this forest holds only 1-hop `ReadLAPSPassword` paths.)*

---

## What each round found and fixed

| round | finding | fix |
|---|---|---|
| 1 | The allow-list was a character class, `^[A-Za-z0-9][A-Za-z0-9._$@-]{0,252}$`. Measured on the forest it passed **1,084 of 1,419 (76.4%)** and refused **168 of 243 group names — 167 for a SPACE**: `PRINT OPERATORS@…`, `ACCOUNT OPERATORS@…`, precisely the principals a command is about. | Replaced by six rules whose load-bearing member is `str.isprintable()`. Passes **1,419/1,419 (100.0%)** and still refuses the whole hostile corpus. |
| 1 | The only wiring test built a `BaseQuery` directly, so it could not see `main.py` or `core.py`. Four one-line mutations each passed the whole suite — deleting the kwarg from either file made the flag a silent no-op; hard-coding `True` in either shipped attacks in **every** report with no flag given. | `_run_main` drives a real `main.main()` over a real `BloodHoundAnalyzer` with only the Neo4j driver faked. |
| 2 | `report.txt` renders a list-valued `extra` through `repr`, and `repr` picks its delimiter from the content. An operand holding `"` turned the template's own `'` openers into `\'`, which POSIX `sh` reads as a **literal quote**; the operand then sat unquoted and `$(…)` executed. Reproduced with a canary. | `"` and `\` refused (`_REQUOTING`). Cost measured: **0 of 2,097** live values carry either. |
| 2 | The paste-fidelity fixture produced a 230-character `report.txt` cell; the forest's command cells run to 584. Truncating the cell at any cap in **[230, 583]** passed the whole suite while cutting real commands apart. | Fixtures rebuilt at their structural maximum and pinned above the forest's longest cell. |
| 3 | The README's paste-source classification was **restated** in Python as three tuples of literals, so `report.md`, `report.html` or `report.sarif` could be promoted to "paste source" in the README and the suite stayed green — three surviving mutations, in the direction that re-opens the hole rounds 2–3 closed. | The classification is now **read out of the README's own table rows**. Editing a marker is a test failure in both directions. |
| 3 | The rule count and the reader-classification were wrong in **both** documents and in opposite ways: the docstring said four rules are about the shell, the README said "two of the six are not" (the same four). | Count and classification derived from `_acceptable`'s own AST and asserted against both documents. Exactly **one** of the six is about the shell. |
| 4 | The four tool spellings shipped (`GetNPUsers.py`, `GetUserSPNs.py`, `secretsdump.py`, `bloodyAD`) are all `command not found` on a stock Kali. Every **argument** was already valid — the defect was `argv[0]` alone, on **6 of 6** emitted commands. | Kali/Debian package spellings, plus `test_no_template_names_a_tool_a_stock_kali_cannot_resolve`. |
| 4 | `secretsdump -outputfile ntds` wrote three files (`.ntds`, `.ntds.kerberos`, `.ntds.cleartext`, mode 0664) relative to `$PWD`, each opened `'w+'` — a second engagement run from the same directory silently destroyed the first client's dump; with a `.resume` file present the mode flips to `'a+'` and two clients' credentials interleave. | Prefix scoped to the domain: `-outputfile '{domain}-ntds'`. |
| 4 | `OPERATOR` sat beside `OPERATOR_PASSWORD`. The documented workflow is a bulk substitution, so `sed 's/OPERATOR/steve/g'` produced `-u steve -p steve_PASSWORD` — a *syntactically valid* password, so the command runs and fails auth against a client's DC: failed-auth events in their logs and plausibly a lockout of the operator's own account mid-engagement. | Prefix-freeness is now a property of the placeholder **set**, pinned by `test_no_placeholder_is_a_prefix_of_another`. (All 21 forest principals containing `OPERATOR` are Groups, so no graph-sourced operand was affected — the defect was entirely in the template text.) |
| 5 | **B1, the headline.** The realm slot's *provenance* was never checked. `Finding.domain` is derived from the source for most detections but is **set** by `dcsync` to `u.name`, the **replicated** domain, while `source` is `n1.name`, the acting principal. Pairing them produced `source=DU@WRAITH.CORP`, `domain=PHANTOM.CORP` -> `'PHANTOM.CORP/DU:ACCOUNT_PASSWORD@DC_HOST'`. No test caught it: all twelve fixture `domain=` literals were `CORP.LOCAL`. | The realm is derived from the **account's own name** and a disagreement refuses the whole emission. |
| 5 | The `@` defect (`_TARGET_FIELDS`) — see G3.2. `@` is AD-legal, clears all six rules, and makes `secretsdump` authenticate as a different account with no error. | `@`, `/`, `:` refused in the account slot alone. Cost: 0 of 1,211. |
| 5 | Nothing checked what a command **said**. Five independent one-token edits to live template text each passed the whole 5,450-test suite, every one verified present in rendered output first. | The content pin: the whole rendered string per catalogue entry from one fixed benign operand set, written out as literals, plus a both-directions coverage pin. |
| 5 | `_READ_LAPS` was attached to the wrong edge — see G3.3. | Entry removed; both `laps` and `sync_laps_password` now carry recorded reasons. |
| 5 | The Run-metadata block listed eleven facts and **not** whether the run was armed. A client-facing artifact could carry ten ready-to-run attacks against the client's own directory and say so nowhere. | `RunMeta.exploit_commands`, serialised and rendered **only when true** so an unarmed run stays byte-identical. |
| 5 | Both AST/quote-parity anti-blindness controls were tautologies — see G2.3. | Rewritten to call the real check. |

---

## Mutations that survived, and why

Each of these is recorded so a future author does not "fix" it and does not re-open it.

**Equivalent mutants — do NOT write a test for these. A test for them cannot fail.**

1. **Deleting `not value` from `_acceptable`.** `_operand("")` returns `""` either way (the empty
   string is falsy so the `and` short-circuits identically); `_domain("")` is refused independently
   by `DOMAIN_FILTER_RE`'s `+`; and `_renderable` refuses on falsiness before a template is ever
   filled. Recorded in `tests/test_exploit_commands.py` above the operand-rule block.

**Survived, then closed:**

2. **Promoting `report.md` / `report.html` / `report.sarif` to "paste source" in the README**, and
   **demoting `report.txt`** — four surviving mutations while round 3 restated the classification in
   Python. Closed by reading the classification out of the README's table.
3. **Truncating the `report.txt` `extra` cell at any cap in [230, 583]** — survived all 5,420 tests
   of the day while cutting real commands apart. At cap 300 the run went from ten command-bearing
   lines to four and the gMSA line ended `…hop_target_objec}` — malformed but still `}`-terminated,
   so it reads complete. At cap 550 the cut landed inside the SID operand, leaving a
   runnable-looking command naming a **different object**. Closed up to the fixtures' length; see
   the residual below.
4. **M14 (`--exploit-commands` allow-listed as a config key)** survived the first draft of
   `test_the_artifact_gains_a_command_only_when_the_flag_asked_for_one`, because the mocked driver
   returns no rows: "no command in `report.json`" was true of an empty file. Closed by recording a
   real finding through the query the run actually built, in both directions.
5. **Neutering `_assert_no_f_string`, `_assert_one_interpolation_inside_fill` and
   `_assert_slots_are_quoted`** each survived their own anti-blindness control on the round-4 tree
   (`real=PASS ctrl=PASS`, reproduced by this gate). Closed by making each control call the real
   function on doctored **input** instead of re-implementing the check.

---

## Residuals — accepted, stated, not closed

1. **The `extra` cell has no length bound, so a length-based truncation pin cannot close that
   class.** `_MAX_OPERAND` bounds the command's one operand, but `hop_source_objectid`, `relation`
   and the rest are whatever the graph holds, so no fixture is *the* maximum. What is bought is that
   every cap which damages a command on the reference forest now fails, with headroom above it.
2. **The LAPS pairing rests on primary sources, because the reference forest contradicts CE's own
   schema.** `SyncLAPSPassword`'s destination is documented as the domain and `ReadLAPSPassword`'s as
   the computer; the decision to give the command to neither rests on that documentation rather than
   on a live row. This forest holds only 1-hop `ReadLAPSPassword` paths, so the multi-hop half of
   the `laps` refusal is unexercised live.
3. **The deb-layout assumption.** Emitted `argv[0]` is the Kali/Debian package spelling. On a
   `pip`/`pipx` or git-clone install the arguments are unchanged and only the program name differs.
   Resolving at render time was considered and refused: it would make report content depend on the
   writing machine's `PATH`, so two operators would get different `report.json` from one graph and
   `--baseline` would compare across the difference.
4. **Printable is not visible.** `isprintable()` is a rule about the Unicode *category*, not about
   rendered width. U+3164 HANGUL FILLER, U+2800 BRAILLE PATTERN BLANK and U+115F/U+1160 the JAMO
   fillers are printable, admitted, and draw nothing. Deliberately not closed: it is a screen risk,
   not a shell risk (all are inert inside the quotes), it is not new with this feature, and closing
   it would mean hand-writing exactly the character list `isprintable` is credited for *not* being.
   The mitigation that works is already in the report — a finding carries the principal's `objectid`
   beside its name, and a SID cannot be spoofed by rendering.

---

## Gate hygiene

No mutation was applied to the repository. Every experiment ran in a copy under
`/home/kali/.claude/jobs/7c0049b1/tmp/GATE1/`; the repo working tree was verified unchanged before
and after. The live forest's census was asserted (1520/16663) before every measurement that used it.
The only writes to the repository are this file, the baseline append and the commit.
