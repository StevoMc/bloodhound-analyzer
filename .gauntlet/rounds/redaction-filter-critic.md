# Redaction filter — a Formatter cannot protect a handler it is not attached to: merge gate

One build round, one merge gate. Verdict **MERGE**, committed on `redaction-filter` (`c781efd`, plus
`97abe85` and this ledger) and fast-forwarded into local `master`.

Branch cut from `master` `0ab3b0c`. The build arrived as uncommitted work in five files: `api.py`,
`docs/plugins.md`, `main.py`, `tests/test_credential_boundary.py`, `utils/redaction.py`.

Figures marked **gate-measured** were produced by this gate. Figures marked **build-reported** come
from the build round's own harness and were not re-run here; where the gate re-derived a claim by
another route, it says so.

---

## The defect: redaction was a property of bhqc's handlers, not of the record

`RedactingFormatter` is a `logging.Formatter`, and a Formatter renders **one handler's output line**.
Every handler bhqc installs got a scrubbed line. A library caller who installs their own handler
formats the **same `LogRecord`** themselves, and got the credential in cleartext.

**Build-reported ablation** against `master`, driven through `api.analyze()` with a registered secret
also passed as `domain`, into a caller-installed plain-formatter buffer:

| level | cleartext occurrences | by logger |
|---|---|---|
| DEBUG | **80** | `neo4j.io` 48, `queries.base` 31, `core` 1 |
| bhqc default (INFO) | **1** | `core` — the scope-state line is a **WARNING** |

The default-level occurrence is the load-bearing one: this was never a `--debug`-only defect. The CLI
was unaffected throughout, because the CLI owns its handlers.

## The fix, and why the placement is the whole fix

A `logging.Filter` runs on the record **before any handler sees it**, so it covers handlers bhqc does
not own. But a filter only works on the **emitting** logger.

`Logger.handle()` applies a logger's own filters solely to records logged **through that logger**.
Propagation is `callHandlers()`, which walks the ancestor chain touching only their **HANDLERS**. An
ancestor's *filters* are never consulted. So a `neo4j.io` record reaches the root logger's handlers
having passed neither the `neo4j` logger's filters nor the root's.

**Both no-ops, measured** — the same `neo4j.io` record carrying a registered secret in three fields:

| placement | secret-bearing fields left in cleartext |
|---|---|
| filter on the `neo4j` **parent** logger | **3 of 3** |
| filter on the **ROOT** logger | **3 of 3** |
| filter on the **emitting** `neo4j.io` logger | **0** |

Hence `_BHQC_LOGGERS` plus `_redaction_targets()`, which enumerate bhqc's six loggers and every live
`neo4j*` logger individually. **Gate-verified** on neo4j 6.3.0: six driver loggers exist at `main`
import (`neo4j`, `.auth_management`, `.io`, `.notifications`, `.pool`, `.session`), the twelve
targets are attached, the **root logger gains no filter**, and a second
`install_redacting_filter()` returns `()` — one filter per target.

## Fail-closed, and why it is a requirement rather than a nicety

Filters run inside `Logger.handle()`, **outside** the `try`/`except` that contains `Handler.emit`.
`Handler.emit`'s containment is what normally turns a formatter bug into a stderr note instead of an
exception; a **filter** has no such containment, so anything it raises propagates into the caller's
own `logger.info(...)` call site — measured, it does.

The blanket guard therefore returns `_withheld(record)`: `<record withheld: redaction failed>` with
`msg`, `args`, `exc_info`, `exc_text` and `stack_info` all dropped. Losing a line beats raising inside
somebody else's logging call, and beats emitting a half-scrubbed one.

Two further shape decisions, both measured by the build:

* **The whole rendered message is redacted, never `msg` and `args` separately.**
  `logger.debug("domain=%s.local", "corp")` renders the secret `corp.local` while neither field
  contains it.
* **A clean record is returned untouched**, so `args` and the format string survive for a structured
  handler; only a record that actually carries a secret is collapsed to pre-rendered text.

## Output parity

**Build-reported.** 66 record shapes across three loggers, armed and disarmed: **byte-identical to
`master` on 65**.

The single divergence is an **improvement**. With a non-`str` `record.stack_info`, master's
`RedactingFormatter` raises inside `Handler.emit`, **losing the line entirely** and dumping **4684
bytes** to stderr; the branch fails closed at **1158 bytes**. No shipped emitter produces that shape.

A live `-H --debug --log-file` run gives 1379 log-file lines, 654 stdout lines and 1859 stderr lines
with **zero diff** against master once timestamps, paths and Bolt connection ids are normalised.
Findings are untouched: default unscoped 289 and heavy 408 / 104 / 289 / 15, all exit 0, fingerprints
byte-identical **in order**, 0 moved in every scope.

## The mutants

**Gate-measured**, and this gate built its own mutant set rather than re-running the build's. Eleven
mutants, each a pure behaviour change at a single anchor asserted **unique** before the edit, file
md5 confirmed to move, and the file restored from a pre-mutation snapshot afterwards
(`md5sum -c`: `utils/redaction.py: OK`, `main.py: OK`). Killed against
`tests/test_credential_boundary.py` (23 tests, 0.25 s).

| # | mutant | result | killed by |
|---|---|---|---|
| M1 | `install_redacting_filter` guard dropped | **SURVIVED** | — |
| M2 | `queries.base` dropped from `_BHQC_LOGGERS` | KILLED | `test_every_bhqc_module_logger_is_a_filter_target` |
| M3 | driver **root only** — the parent-filter no-op | KILLED | `test_every_live_driver_logger_is_a_filter_target` (+1) |
| M4 | **root logger only** — the root-filter no-op | KILLED | `test_every_live_driver_logger_is_a_filter_target` (+4) |
| M5 | scrubbing disabled while armed | KILLED | `test_a_propagated_driver_record_is_scrubbed_for_a_foreign_handler` (+4) |
| M6 | per-field masking instead of the rendered message | KILLED | `test_a_secret_spanning_the_format_arg_boundary_is_scrubbed` (+2) |
| M7 | `exc_text` trailing newline kept | KILLED | `test_an_exception_record_renders_byte_identically_to_the_formatter_alone` |
| M8 | `getMessage()` failure not forced | KILLED | `test_an_unprintable_argument_does_not_reach_handle_error` |
| M9 | fail-closed guard removed (re-raise) | KILLED | `test_the_filter_never_raises_into_the_logging_call_site` |
| M10 | `_withheld` leaves `exc_info` attached | **SURVIVED** | — |
| M11 | `install_redacting_filter()` call removed from `main` | KILLED | `test_every_live_driver_logger_is_a_filter_target` (+4) |

**9 killed, 2 survived.** M3 and M4 are the two no-op placements, and both die — the enumeration is
pinned, not merely written.

### Survivor 1 — M1, `install_redacting_filter`'s idempotence

Dropping `if _FILTER not in logger.filters` survives **all 5557 tests**. Unreachable from shipped
code (one call site, `main.py:80`, at module import); the only observable is an unbounded
`logger.filters` list. Coverage independently flags `utils/redaction.py 534->532` as the **sole
partial branch** in the new code, which is exactly this guard.

### Survivor 2 — M10, and the gate found it, not the build

Deleting `safe.exc_info = None` from `_withheld` leaves the live exception attached to the withheld
record. **Measured** with a synthetic secret and a caller's plain handler: **36 bytes / 0 cleartext
occurrences** shipped, **247 bytes / 1 occurrence** mutated — with all 23 tests still green.

The shipped line is correct; only the pin is missing. The arm is reached only when the scrub itself
raises, so this is defence-in-depth behind an already-unreachable path — but note the shape of the
gap: **"fails closed" is pinned for *raising*, not for *what the withheld record still carries*.**
Recorded in `.gauntlet/memory/baseline.md` (`97abe85`) rather than fixed, so the suite figures in
`c781efd` stay the ones that were measured.

## The idempotence correction

**Gate-measured, re-derived against the current code rather than inherited.** An earlier wave
recorded "`redact` was verified idempotent over 10 traceback shapes rather than assumed" in a
position where a reader takes it for a property of `redact`. It is not one.

Over a mask-free alphabet (`a`, `:`, `@`, `/`), so nothing can coincidentally re-synthesise `MASK`:
**5183 counterexamples over 349 440 shapes**, of which **0 leak** the registered secret, **0** fail to
reach a fixpoint by the second application, and **1** touches the scheme (a secret that is literally a
substring of the operator's own `scheme://`).

The mechanism is safe **mask-collapse inside a URL userinfo**: the by-value replacement pass runs
*after* `_USERINFO_RE`, so it can leave a `/` or `@` that the next pass's userinfo match now sees —
`a://u:aaa/@h` -> `a://u:a***@h` -> `a://u:***@h`. Every divergence masks the **same or more**, never
less. Do not write a test asserting `redact(redact(x)) == redact(x)`; it is false, and it is false
*safely*.

A wider adversarial alphabet including `*` also produces apparent "leaks" (96 of them). Those are
secrets built from mask characters, where masking one occurrence synthesises the secret's own
spelling beside it — an artefact of the probe, not a credential surviving. Worth stating because the
naive sweep reports them as failures and would send the next wave chasing a leak that is not there.

## What is not covered

**Plugin loggers, and they cannot be.** `--plugins`/`--plugin-dir` import arbitrary Python that may
log under any name, so no enumeration reaches them; measured, a plugin logging under
`some_plugin.deep.child` leaks in all four fields. `api.py` and `docs/plugins.md` now state this with
the remedy — attach the filter to **the logger you actually log through**, which measures 0. Not to a
parent of it, and not by calling `install_redacting_filter()`: both were measured leaving all four
occurrences in cleartext, by the same dispatch rule as M3 and M4.

Seven further residuals — the one-shot driver-logger snapshot, the single-spelling `getLogger` sweep
regex, record `extra=`, the shared-driver host, the `meta.domain_filter` echo — are recorded in
`.gauntlet/memory/baseline.md`.

## Suite and gates

* `redaction-filter`: **5557 passed**, coverage **99.73%** against a 97% floor.
* `uv run make check` **exit 0** — ruff, format check, mypy, `mypy --strict` on the prod surface,
  xenon rank-C, pytest with coverage. Exit code captured directly, never through a pipe.
* 5549 -> 5557 = the 8 tests this wave added.

## LESSONS

**A structural fix must be verified against the runtime's actual dispatch rules, not against a mental
model of them.**

Three placements for a redaction filter are obvious: the root logger, the `neo4j` parent, the
emitting logger. Two of the three are **no-ops**, and nothing about the code says so — `addFilter`
succeeds, the filter object is installed, `logger.filters` is non-empty, and not one record ever
reaches it. The rule that decides this lives in `Logger.handle()` and `callHandlers()`: a logger's
filters gate records logged *through* it, while propagation carries a record to ancestors'
**handlers** only.

The trap is that **every direct-to-logger test passes both no-ops.** A test that attaches the filter
to logger *X* and then logs through *X* is testing the filter, not the placement — and it is green on
a configuration that protects nothing in production, where the record originates two levels down in
somebody else's library. The pins that kill M3 and M4 are the ones that emit from the **real**
producer and read a **foreign** handler's buffer.

The same rule is the whole content of the plugin carve-out: the advice "call
`install_redacting_filter()` from your plugin" is the parent-filter no-op wearing a different hat, and
`docs/plugins.md` now says so in the same breath as the remedy.

Corollary, from M10: **a "fails closed" claim needs pinning in two directions** — that the failure
path is *taken*, and that what it emits carries nothing. This gate's mutant set found the second
direction unpinned only because it mutated the withheld record's *contents* rather than the guard
that produces it.
