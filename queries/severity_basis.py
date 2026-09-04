"""The ``extra["severity_basis"]`` vocabulary — WHY a finding got its tier.

Severity in this tool is deliberately *context-modulated*: the same detection
emits at different tiers depending on what the row says. An enabled Guest is
``medium`` and a disabled one ``info``; unconstrained delegation is ``info`` on
a Domain Controller (it is by design there) and ``high`` anywhere else; a gMSA
password read is ``info`` when the reader is the member host that exists to use
it and ``critical`` when the reader is a user account. That modulation is
correct and is pinned by tests — but until now it was **invisible**. An operator
comparing two domains saw ``unconstrained_delegation`` at ``info`` in one report
and ``high`` in another with nothing in either file explaining the difference,
which reads as arbitrary and erodes trust in every other tier.

So every context-modulated severity call site records a short, stable,
low-cardinality slug in ``extra["severity_basis"]`` naming the reason. The slug
is *not* the severity (that is ``Finding.severity``) and *not* free text: it is
one value from the closed vocabulary below, so a report consumer can group,
filter and diff on it, and so a reader can audit a tier without re-deriving the
branch from source.

Rules for a future detection:

* the slug names the DECIDING FACT, not the tier — ``target_is_dc``, never
  ``info``. Two slugs may map to the same tier (``guest_disabled`` and
  ``guest_unknown`` are both ``info``) and that is the point: they are different
  reasons, and a slug that said "disabled" about a row the data calls "unknown"
  would be the same false assurance the detections already guard against.
* it is low-cardinality and stable. Never interpolate an AD-derived value (a
  principal name, an OS string, a count) into it — that would make it unusable
  for grouping and would carry attacker-controlled text into a new field.
* adding a slug means adding it here. ``tests/test_severity_basis.py`` sweeps
  ``queries/*.py`` for every literal recorded under this key and fails in BOTH
  directions: an undocumented slug, and a documented slug nothing emits.

Adding a basis must never change a severity. It is an annotation on the
decision, not a new input to it.
"""

from __future__ import annotations

#: Every slug a query may record under ``extra["severity_basis"]``, mapped to
#: the fact that decided the tier. Grouped by the module that emits it.
SEVERITY_BASIS_VOCABULARY: dict[str, str] = {
    # --- queries/acl_analysis.py -------------------------------------------
    "privileged_target": "control edge onto a privileged / Tier-0 target",
    "unprivileged_target": "control edge onto an ordinary object",
    "broad_control_tier0_target": "breadth roll-up, at least one target is Tier-0",
    "broad_control": "breadth roll-up, no Tier-0 target",
    # --- queries/adcs.py ---------------------------------------------------
    "golden_cert_ca": (
        "an Enterprise CA is trusted for NT auth in the domain and can mint a "
        "certificate for any principal in it"
    ),
    # --- queries/constrained_delegation.py ---------------------------------
    "constrained_protocol_transition": (
        "constrained delegation WITH protocol transition (TRUSTED_TO_AUTH_FOR_DELEGATION): "
        "the account can mint a ticket for any principal with no victim interaction"
    ),
    "constrained_s4u2proxy_only": (
        "constrained delegation without protocol transition: forwarding only, so an "
        "attacker needs a victim ticket first"
    ),
    # --- queries/dnsadmins_members.py --------------------------------------
    "dnsadmins_group_member": "nested inside a Tier-0 DnsAdmins group",
    # --- queries/gpo_control.py --------------------------------------------
    "gpo_target_tier0": "write control over a GPO that is itself Tier-0 marked",
    "gpo_links_tier0": "write control over a GPO linked to a Tier-0 OU or domain",
    # --- queries/guest_account.py ------------------------------------------
    "guest_enabled": "the built-in Guest account is enabled",
    "guest_disabled": "the built-in Guest account is disabled",
    "guest_unknown": "the collector returned no `enabled` value for Guest",
    # --- queries/krbtgt_password.py ----------------------------------------
    "krbtgt_never_rotated": "no usable pwdlastset on the krbtgt account",
    "krbtgt_rotation_overdue": "krbtgt password older than the warn threshold",
    "krbtgt_rotation_current": "krbtgt password rotated within the threshold",
    # --- queries/ou_control.py ---------------------------------------------
    "container_holds_tier0": "write control over an OU/Container that holds a Tier-0 object",
    # --- queries/privilege_escalation.py -----------------------------------
    "path_length_le_2": "escalation path of 2 hops or fewer",
    "path_length_gt_2": "escalation path longer than 2 hops (or length uncollected)",
    "computer_admin_to_computer": "computer holds local admin over another computer",
    "generic_all_over_privileged_object": "non-admin user holds GenericAll over a privileged object",
    "nested_tier0_group": "non-admin user nested inside a Tier-0 / DA group",
    # --- queries/rbcd.py ---------------------------------------------------
    "rbcd_configured": "RBCD is already configured (an AllowedToAct edge exists)",
    "write_primitive_only": "holds a write primitive; RBCD is not configured yet",
    # --- queries/read_secret.py --------------------------------------------
    "reader_is_computer": "gMSA read by the member host designed to use it",
    "reader_is_group": "gMSA read by a group, so every member can retrieve it",
    "reader_is_user": "gMSA read by a user account",
    "reader_is_unclassified": "gMSA reader whose node labels do not classify it",
    "secret_read_any_reader": "LAPS / sMSA secret read; the tier does not depend on the reader",
    # --- queries/unconstrained_delegation.py -------------------------------
    "target_is_dc": "unconstrained delegation on a Domain Controller (by design)",
    "non_dc": "unconstrained delegation on a computer that is not a DC",
    "unconstrained_user": "unconstrained delegation on a user account",
    "coerce_to_tgt": (
        "BloodHound CE confirms the unconstrained-delegation host can be coerced into "
        "capturing a Domain Controller's TGT"
    ),
    # --- queries/unsupported_os.py -----------------------------------------
    "os_end_of_life": "release past its last update on every programme",
    "os_esu_only": "release patchable only under a paid extended-security programme",
    # --- queries/weak_password_policy.py -----------------------------------
    "dontreqpreauth": "Kerberos pre-authentication is not required (AS-REP roastable)",
    "pwd_never_expires": "the account's password never expires",
    "password_not_required": "PASSWD_NOTREQD is set, exempting the account from the policy",
}
