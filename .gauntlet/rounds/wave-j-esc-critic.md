# Wave J — ESC2 / ESC7 / ESC8 / ESC11 / ESC15 re-derivation

**Verdict: BLOCKED. No detection shipped, and that is the deliverable.**

Five parallel read-only measurement agents (Opus), one per ESC, against the live reference forest.
Not one reached the adversarial-refutation stage, because not one returned `BUILDABLE`. Every
decisive number below was re-verified by the orchestrator with independent Cypher.

The plan's own gate: *"break every new finding down by edge type and template before merge; any
single raw permission dominating the count is the Enroll signature and reports BLOCKED."* It fired
on four of the five, and the fifth was already shipped.

## The five verdicts

| ESC | verdict | naive rows | why |
|---|---|---|---|
| **ESC2** | BLOCKED | 24 | 20/24 rows have a Tier-0 source; the 4 that survive are **one principal's one bare `Enroll`**, and that principal is already reported critical |
| **ESC7** | ALREADY_COVERED | 28 | it *is* `ManageCA`/`ManageCertificates`; `adcs_control` already emits 26 of the 28 at `high` |
| **ESC8** | NOT_MEASURABLE | — | web-enrollment / NTLM preconditions carried by **no property in the graph** |
| **ESC11** | NOT_MEASURABLE | — | `IF_ENFORCEENCRYPTICERTREQUEST` **absent from the database's 100 property keys** |
| **ESC15** | BLOCKED | 36 | fully measurable, and **0 of 36 rows have a non-Tier-0 source** |

## Orchestrator re-verification (independent Cypher, READ_ACCESS only)

```
property keys in DB                     100      token hits for interface/encrypt/icpr/
                                                 rpc/editf/webenroll/relay/ntlm/http: NONE
ADCSESC* types live   ESC1, 3, 4, 6a, 6b, 9a, 9b, 10a, 10b
CertTemplate :Tag_Tier_Zero            106/106
Enroll census            304 edges · 304 -> Tier-0 target · 229 from Tier-0 source
ESC15 candidate rows        36 · non-Tier-0 sources 0
ESC7 raw edges              ManageCA 16 + ManageCertificates 12 = 28
```

The only `epa` token hit is `hascrosscertificatepair` / `crosscertificatepair` — an incidental
substring, not an EPA property. Every agent figure I checked reproduced exactly, with one
immaterial difference: an agent reported 226 Enroll edges from a Tier-0 source where I measure
**229**. My number is the one recorded.

## Three findings worth more than the wave

**1. A Tier-0 *target* test has zero discriminating power on certificate objects.**
All **106/106** `CertTemplate` nodes carry `:Tag_Tier_Zero` *and* `system_tags = 'admin_tier_0'`,
and **all 304** `Enroll` edges point at a Tier-0 node. So "reaches a Tier-0 target" is true of every
candidate row and cannot rank or filter anything. ADCS detections must be scoped through the
**source**. This generalises beyond Wave J — any future detection scoping through a Tier-0 target
set must check whether that set is discriminating on the object class it is filtering.

**2. The `certificateapplicationpolicy` trap — a 4.9x over-fire waiting to happen.**
It looks like the natural "no EKU" signal and it is not. **51 of 106** templates have an empty
`certificateapplicationpolicy`, but **43 of those 51** have a non-empty `effectiveekus`. Keying the
test on it instead of `effectiveekus` inflates the candidate set 12 -> 51 templates and the row
count 24 -> 117. Any-Purpose agrees exactly between the two fields (the same 4 templates); emptiness
does not.

**3. `ADCSESC13` is spelled in this module's alternation and has zero instances live.**
`CALL db.relationshipTypes()` returns ESC1/3/4/6a/6b/9a/9b/10a/10b — no ESC13. BHCE demonstrably
does compute ESC13, so the literal is correct and simply unexercised on this forest. It fails safe
(a wrong or absent edge name returns no rows), but it is **unverified against live data** and should
be described that way rather than as confirmed coverage.

Corollary, and the reason the premise test in the brief was sound but insufficient: absence from
`db.relationshipTypes()` alone **cannot** distinguish "BHCE does not compute it" from "computes it,
zero instances here". The positive evidence is what settles it — this forest contains a textbook
ESC2 condition (4 Any-Purpose templates, no manager approval, `authenticationenabled`, enrollable by
Authenticated Users, published to an NTAuth-trusted CA) and BHCE emitted **no** `ADCSESC2` edge for
it.

## Why each one failed, in one line each

- **ESC2** — the two filters meant to make it selective are inert here: `requiresmanagerapproval=true`
  exists on 4 templates, **none** of them an ESC2 candidate, and all 12 candidates have
  `authenticationenabled=true`. So neither clause removes a single row, and what is left is
  `Enroll`.
- **ESC7** — set-identical to two of `adcs_control`'s four primitives. Running the **production**
  `adcs_control` statement verbatim against the live graph returns 30 rows, of which the
  ManageCA+ManageCertificates half is 26. Applying `adcs_escalation`'s Tier-0-source guard on top
  leaves **2 rows, both the same principal**.
- **ESC8** — the 4 `EnterpriseCA` nodes carry 24 property keys; not one names a web endpoint, an
  HTTP URL, NTLM, EPA or channel binding. Without the discriminator it degrades to `Enroll`, where
  Authenticated Users + Domain Users alone are 40 of 62 post-filter rows.
- **ESC11** — stronger than unpopulated: the property key does not exist in the database at all, so
  there is no null column to interpret and nothing that could later become populated without a
  collector change.
- **ESC15** — fully measurable and still blocked. 100% `Enroll` domination *and* 100% Tier-0
  sources. Verified twice by the agent, against the bare `:Tag_Tier_Zero` label and against the
  project's own `_is_tier0` predicate; both agree, and I reproduced the 36/0 split independently.

## What shipped

Nothing executable. `queries/adcs.py`'s "explicitly out of scope" paragraph gained the *measured*
reasons these five are absent, because the next author to reach for them reads that docstring rather
than this ledger — and the standing reason recorded there ("we would duplicate BHCE's
post-processing") is **not true of these five**, which BHCE does not post-process. Leaving only that
reason in place would have invited exactly this wave to be run again.

## Sample-size caveat, stated rather than buried

4 `EnterpriseCA`, 2 `NTAuthStore`, 106 `CertTemplate`, 5 domains. `NOT_MEASURABLE` for ESC8/ESC11 is
a statement about **this forest's schema**, which is a collector-version fact and would not change
with a bigger estate of the same shape. The `BLOCKED` verdicts for ESC2/ESC15 rest on Tier-0-source
saturation and `Enroll` domination, which are structural to how AD CS grants enrollment and are
expected to hold on real estates — but a production forest with genuinely delegated, non-Tier-0
template enrollment could in principle move ESC15. Re-measure before assuming this verdict travels.
