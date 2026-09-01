# Wave 5 · Detection coverage + reporting hygiene · verdict: PASS (7/7) + 1 live-gate fix

**Scope:** the 7 `do-next` items from the 2026-08-31 next-phases analysis, built as one workstream
on branch `wave5-coverage` (cut from `master` `52dfec0`), each via a builder → **blind** critic loop
(offline: suite + mutation only). The load-bearing driver: bhqc was **structurally blind to the
post-2021 AD escalation surface** — a path to Domain Admins via `AddKeyCredentialLink`, an ADCS ESC,
or a gMSA-password read exited **0** under `--fail-on critical`.

## The seven items (all offline round 1 = PASS)

| # | Commit | Item |
| --- | --- | --- |
| 6 | `eff2036` | Drop unused `rich` dep (+ prettytable `<4`); markdown-it-py/mdurl leave the closure |
| 7 | `5d03644` | Mark `DOMAIN_ADMIN_RIDS_RE`/`KRBTGT_RID_RE` as Cypher-only (Python `re.compile` raises) |
| 1 | `793d2aa` | `AddKeyCredentialLink` + `ReadGMSAPassword` → `CRITICAL_ACL_EDGES` (already-rendered INFO rows flip critical) |
| 3 | `9265989` | Read-the-secret family: `ReadGMSAPassword`/`SyncLAPSPassword`/`DumpSMSAPassword` (untyped source reaches Computer, critical) |
| 2 | `9142097` | ADCS family: `adcs_escalation` (ESC* composites) + `adcs_control` (CA/template primitives), critical |
| 4 | `3be5482` | Stable per-finding `fingerprint` keyed on `extra['objectid']`, else `(query,source,target,domain)`; emitted in json/csv |
| 5 | `bc9d4cd` | SARIF 2.1.0 reporter (`ruleId`, error/note, `partialFingerprints` from #4); `-r sarif` |

## Orchestrator independent re-verification (the critics are unaudited)

- Full suite **2847 passed**, exit 0; `ruff check` + `ruff format --check` (84 files) + `mypy` (84
  files) all clean; `master` untouched; tree clean; each item's diff surgical.
- **Runtime introspection (a different mechanism than the critics' file-sed):** `_is_critical_edge`
  returns critical for `AddKeyCredentialLink`/`ReadGMSAPassword` and INFO for `GenericAll`;
  `read_gmsa_password`/`sync_laps_password`/`dump_smsa_password` and `adcs_escalation`/`adcs_control`
  all in `critical_queries()`; the new Cypher carries the real BHCE edge spellings.
- **#4 critic was asleep** — it returned junk evidence ("short test") yet passed the item. Re-verified
  #4 myself: the objectid-preference and name-fallback are correct and pinned by 7 tests (the
  same-objectid-different-name equality at `tests/test_findings.py:105` is the load-bearing kill).

## Live gate — read-only `bhqc -H --no-limit` on the BHCE reference DB (the offline blind spot)

The new detections **fire on real data**, proving the edge names are valid Cypher and closing the
false-clean: `critical_total` **214 → 654**, exit **2**, SARIF 2.1.0 valid (927 results, every one
carrying a `partialFingerprints`), argv redacted, **0 credential leak**.

**Defect the offline critic could not catch (no live data):** `adcs_control` flagged **302 bare
`Enroll` edges as critical**. `Enroll` (enrollment rights on a template/CA) is a normal permission
held by nearly every principal — an attack path only combined with a misconfigured template, which
the `ADCSESC*` composites already model. This is a benign-row-flip; it violates the wave's
"no benign row flips to critical" bar.

## Fix round — drop `Enroll` (`8cd3a23`)

Builder removed `Enroll` from `ADCSControlQuery`'s relationship alternation (leaving
`ManageCA|ManageCertificates|WritePKIEnrollmentFlag|WritePKINameFlag`), dropped it from the docstring
+ remediation, and added `test_enroll_is_not_a_critical_control_edge` pinning that a bare `Enroll`
yields no critical finding while the four genuine control edges each still fire.

> The fix-round **workflow critic errored mechanically** (StructuredOutput retry cap — a telemetry
> fault, not a code fault). Verification below is the orchestrator's, and is authoritative for this
> commit.

- Full suite **2847 passed** (+1 the new pin test); ruff/format/mypy clean; diff surgical (7 lines in
  `adcs.py`, the test).
- **Live re-gate:** `critical_total` **654 → 352** — the 302 `Enroll` false positives gone; `Enroll`
  appears in **0** critical rows. `adcs_control` now `ManageCA` 15 / `ManageCertificates` 12 /
  `WritePKIEnrollmentFlag` 2 / `WritePKINameFlag` 2; `adcs_escalation` **93 unchanged** (ESC1/3/4/
  6a/6b/9a/9b/10a/10b); secret-reads unchanged (gMSA 9 / sLAPS 4 / sMSA 3). Exit 2; 0 leak.

## Notes

- **Minor scope:** the ADCS commit `9142097` folded in a whitespace-only reflow of
  `tests/test_neo4j_connection.py` — it fixes **pre-existing `ruff format` drift already red on
  `master`** (from the neo4j migration `f2e4cbc`). Benign and beneficial, but mis-scoped into the ADCS
  commit rather than its own.
- **Scoped OUT (documented, not a gap claim):** computing ESC1 from raw `CertTemplate` properties
  (`enrolleeSuppliesSubject` + client-auth EKU + enrollment rights) — a separate XL effort; the wave
  consumes only BHCE's already-post-processed `ADCSESC*` composites. Computer-sourced shadow
  credentials and the NTLM-coercion / cross-domain-trust families remain `needs-product-decision`.
