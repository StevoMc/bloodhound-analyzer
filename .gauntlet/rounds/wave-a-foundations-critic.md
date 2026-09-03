# Wave A — foundations. Verdicts.

Backlog gauntlet, wave A of 8. One builder (opus) -> blind critic (opus, never saw the builder's account)
-> orchestrator re-verification + live gate. Merged ff-only -> master `ff08599`.

## Scope

A1 extract `core.py`'s terminal summary -> `utils/terminal_summary.py` (751->638 lines, output
byte-identical) · A2 `Row` alias on the three outlying handlers · A3 drop the `main.os` re-export ·
A4 correct the recorded SCHEMA_VERSION (3->4) · A5 enable ruff `N` + `RUF`, record `C90`/`D` as documented
non-goals · A6 per-run stdout ownership · A7 enforced read-only Bolt boundary · A8 marker legend.

## Blind critic: OVERALL PASS

`make check` exit 0 twice (before and after all mutation work), 3254 passed, coverage 99.70%, 28 files
+905/-244, HEAD still `9cad347`, no test deleted/xfailed, no new `# type: ignore` / `# pragma: no cover`.

Mutation proofs (all with `cp` restore — the work was uncommitted, so `git checkout` would have destroyed it;
tree verified restored by `git diff | md5sum`):

| reverted | failed |
|---|---|
| accept-set check moved AFTER `_classify` | 3 — incl. the reader-role-read-as-bad-password defect |
| probe treats a successful write as acceptable | 1 — *did not raise* `Neo4jReadOnlyError` |
| `default_access_mode=READ_ACCESS` dropped from `run_query` | 1 |
| `tx.commit()` instead of `tx.rollback()` | 1 |
| stdout ownership back to process-global `redirect_stdout` | 1, and its terminal + transcript halves are **independently** load-bearing (verified by disabling each) |
| `muted_stdout()` back to `redirect_stdout(StringIO())` | 1 |
| `C.GRAY` captured at module scope | 3 — incl. two pre-existing colour-governance pins |
| banner moved outside the capture context | 4 |

A1 proved by a differential harness against `git show 9cad347:core.py` loaded as a live module: **6048 cases,
0 mismatches**. Colour governance re-proved by an AST sweep for module-level `C.<ATTR>` assignments: none.

## Orchestrator re-verification

- **The builder overruled the spec on `A7`, and was right.** The design brief specified
  `with session.begin_transaction() as tx:`, believing `__exit__` rolls back. It **commits** —
  `TransactionBase._exit` lines 72-74, confirmed empirically (clean exit emits `commit`, exception exit emits
  nothing). Had the brief been followed, a server not enforcing read mode would have had the probe's `CREATE`
  **committed**. The builder verified the driver itself and used an explicit `finally: tx.rollback()`.
- The builder also corrected two orchestrator errors: the `C90` rationale (xenon `--max-absolute C` permits
  CC<=20 vs ruff `C901`'s 10 — xenon is *looser* per function, so the right call had the wrong reason), and a
  `ruff --select` measurement that **replaced** rather than extended the select list, inflating `RUF100`
  41 -> the real 32.
- **Live gate** (BHCE reference forest, read-only): findings **byte-identical** to master across default /
  heavy / scoped / unknown-domain (278 / 397 / 196 / 0); exit codes unchanged (0/0/0/3); after four live runs
  the graph is unchanged (1520 nodes / 16663 relationships) with **0 `BhqcReadOnlyProbe` nodes persisted**;
  0 credential leaks.
- One orchestrator false pass, caught and corrected: a live-gate loop passed `-H --no-limit` through an
  unquoted variable — **zsh does not word-split unquoted parameters**, so argparse rejected it, the report
  json was never written, and `diff` against a missing file reported "0 differing". Re-run with literal
  arguments. The lesson from `progress.md`'s own orchestration notes: a comparison that cannot fail is not a
  comparison.

## Critic advisories the orchestrator acted on

- **D3** the proxy replaces `sys.stdout` permanently but lacked the real stream's attribute surface. Added
  `__getattr__` delegation + `writable()`, with a `fallback`-by-name guard against recursing on a half-built
  proxy. New pin; mutation-proved (removing them fails it).
- **D4** rollback was pinned only on the write-succeeds path — not on the *refusal* path, which is the normal
  one on a correct server. Added `commit.assert_not_called()` / `rollback.assert_called_once()` there;
  reverting rollback->commit now fails **2** tests instead of 1.
- **D2** added the missing one-line "why" for `io.IOBase` over `io.TextIOBase` (typeshed declares
  `encoding`/`errors` writeable, so the read-only properties are a `mypy --strict` override error).
- **D6** the ruff select list could be silently emptied with nothing failing. Added
  `test_the_lint_families_the_gate_selects_are_never_silently_dropped`, mirroring the coverage-floor ratchet;
  mutation-proved by deleting `RUF`.
- **D1** accepted, not actioned: `_print_scope_banner` moved against the brief's "leave it where it is", but
  the `_print_scope_and_errors` the brief *did* move calls it, and keeping one `redact()` call rather than two
  is the safer read. Behaviourally byte-identical.
- **D5** accepted: `implicit_reexport` extended to `utils.hardening` follows the documented house pattern
  (6 modules already). The string-target monkeypatch alternative works but is equivalent at runtime and merely
  hides the access from mypy.

Final: `make check` exit 0, **3256 tests**, coverage **99.70% -> 99.71%** (`utils/hardening.py` 100%).
