"""What to do about each detection — one :class:`Remediation` per query.

A finding that names a problem and not its fix is a ticket the operator has to
research before they can act on it. This is the closed catalogue: every
registered query has an entry, and ``tests/test_remediation.py`` sweeps it in
BOTH directions — a query without guidance fails, and guidance for a query that
no longer exists fails too — the same shape as the ``severity_basis``
vocabulary sweep, and for the same reason (a one-way check rots into a list
nothing emits).

**This module never interpolates.** It contains no f-string, no ``.format`` /
``.format_map``, no ``%`` and no ``+`` — all four pinned by an AST test — so it
is *structurally* incapable of carrying an AD name, description or SPN into
report text. That matters because remediation prose reaches every one of the
six output formats, and the value of a per-finding template ("reset PRINCIPAL's
password") is not worth reopening the injection surface the escapers exist to
close. Guidance that genuinely needs a per-row value belongs in the finding's
own ``extra``, which is already escaped.

**References carry no URLs.** They name a document, a vendor article or a MITRE
technique so an operator can search for it; the HTML report guarantees it
fetches nothing from the network, and a link in a deliverable that an analyst
opens is a read-receipt (and a phishing vector) waiting to happen. The Markdown
escaper neutralises link syntax for exactly this reason.
"""

from __future__ import annotations

from collections.abc import Iterable

from utils.findings import Remediation

#: The date this catalogue's entries were last reviewed as a whole. One value
#: rather than per-entry drift: an operator asking "is this advice current?"
#: wants one answer, and a per-entry date nobody updates is worse than none.
CATALOGUE_REVIEWED = "2026-09-04"

REMEDIATIONS: dict[str, Remediation] = {
    "acl_analysis": Remediation(
        summary=(
            "Remove the write/control ACE the non-privileged principal holds over the "
            "target object, or move the target out of that principal's control scope."
        ),
        steps=(
            "Open the target object's Security tab and identify the ACE granting "
            "GenericAll / GenericWrite / WriteDacl / WriteOwner / Owns / AllExtendedRights.",
            "Remove the ACE, or narrow it to the specific property set the principal "
            "genuinely needs.",
            "For a Tier-0 target, verify AdminSDHolder is not re-applying the ACE every "
            "hour, and clean the AdminSDHolder container itself if it is.",
            "Re-run BloodHound collection and confirm the edge is gone.",
        ),
        references=(
            "Microsoft: Active Directory security groups and AdminSDHolder",
            "MITRE ATT&CK T1222 - File and Directory Permissions Modification",
        ),
        since=CATALOGUE_REVIEWED,
    ),
    "adcs_control": Remediation(
        summary=(
            "Restrict who holds ManageCA, ManageCertificates or the PKI flag-write "
            "rights on the Enterprise CA and its templates."
        ),
        steps=(
            "On the CA, review Security for ManageCA (CA Administrator) and "
            "ManageCertificates (Certificate Manager) and remove non-Tier-0 holders.",
            "On each affected template, remove Write permissions from principals that "
            "do not administer PKI.",
            "Enable CA audit logging for role changes so a re-grant is visible.",
        ),
        references=(
            "SpecterOps: Certified Pre-Owned - abusing AD CS",
            "Microsoft: Active Directory Certificate Services role separation",
        ),
        since=CATALOGUE_REVIEWED,
    ),
    "adcs_escalation": Remediation(
        summary=(
            "Fix the certificate template or CA configuration BloodHound already "
            "reconciled as abusable, then re-collect to confirm the ESC edge is gone."
        ),
        steps=(
            "Disable enrollee-supplies-subject on the template unless it is genuinely "
            "required, and require manager approval where it is.",
            "Restrict enrollment and enrollment-agent rights to administrative principals only.",
            "Remove the EDITF_ATTRIBUTESUBJECTALTNAME2 flag from the CA if it is set.",
            "Enforce strong certificate mapping on the domain controllers.",
        ),
        references=(
            "SpecterOps: Certified Pre-Owned - abusing AD CS",
            "Microsoft KB5014754: certificate-based authentication changes",
        ),
        since=CATALOGUE_REVIEWED,
    ),
    "adcs_golden_cert": Remediation(
        summary=(
            "The Enterprise CA can mint an authentication certificate for any principal "
            "in the domain, so whoever reaches the CA host owns the domain. Protect the "
            "key and constrain what a certificate can assert."
        ),
        steps=(
            "Treat the CA host as a Tier-0 asset: restrict interactive and remote logon "
            "to Tier-0 administrators, and keep it off general-purpose management tools.",
            "Move the CA private key into an HSM, or at minimum mark it non-exportable, "
            "so a host compromise does not hand over the signing key itself.",
            "Enable strong certificate mapping on every domain controller so a forged "
            "subject alternative name is not honoured for Kerberos authentication.",
            "If the CA does not need to issue client-authentication certificates for "
            "this domain, remove it from the NTAuth store instead.",
        ),
        references=(
            "Microsoft: KB5014754 - certificate-based authentication changes",
            "SpecterOps: Certified Pre-Owned - Golden Certificates",
        ),
        since=CATALOGUE_REVIEWED,
    ),
    "asrep_roast": Remediation(
        summary=(
            "Re-enable Kerberos pre-authentication on the account; its password hash "
            "is offline-crackable by any unauthenticated principal until you do."
        ),
        steps=(
            "Clear DONT_REQ_PREAUTH on the account.",
            "Where a legacy application genuinely needs it, rotate the password to a "
            "long random value and treat the account as Tier-0.",
        ),
        references=("MITRE ATT&CK T1558.004 - AS-REP Roasting",),
        since=CATALOGUE_REVIEWED,
    ),
    "constrained_delegation": Remediation(
        summary=(
            "Review each constrained-delegation target; with protocol transition the "
            "account can impersonate any principal to the named services."
        ),
        steps=(
            "Remove services from msDS-AllowedToDelegateTo that the account no longer needs.",
            "Prefer resource-based constrained delegation, configured on the resource.",
            "Add sensitive accounts to Protected Users or mark them "
            "'account is sensitive and cannot be delegated'.",
        ),
        references=("Microsoft: Kerberos constrained delegation overview",),
        since=CATALOGUE_REVIEWED,
    ),
    "dcsync": Remediation(
        summary=(
            "Remove the directory-replication rights; a principal holding them can "
            "extract every credential in the domain, krbtgt included."
        ),
        steps=(
            "On the domain object, remove Replicating Directory Changes and "
            "Replicating Directory Changes All from every non-Tier-0 principal.",
            "Verify no group nesting re-grants it, and re-check after any Azure AD "
            "Connect or backup-agent installation.",
            "If the right was held by an attacker, treat the domain as compromised and "
            "rotate krbtgt twice.",
        ),
        references=("MITRE ATT&CK T1003.006 - DCSync",),
        since=CATALOGUE_REVIEWED,
    ),
    "dnsadmins_members": Remediation(
        summary=(
            "Empty DnsAdmins of principals that do not administer DNS; a member can "
            "load an arbitrary DLL into the DNS service, which runs as SYSTEM on a DC."
        ),
        steps=(
            "Review DnsAdmins membership, including nested groups, and remove every "
            "principal that does not operate the DNS server role.",
            "Where DNS administration is genuinely delegated, give the operators a "
            "dedicated Tier-0 account and manage it as Tier-0.",
            "Audit the DNS service for a ServerLevelPluginDll registry value and alert "
            "on writes to it.",
            "Move the remaining members under the same protections as Domain Admins "
            "(Protected Users, no logon to Tier-1/2 hosts).",
        ),
        references=(
            "Microsoft: DNS Server ServerLevelPluginDll registry setting",
            "MITRE ATT&CK T1574.001 - Hijack Execution Flow: DLL",
        ),
        since=CATALOGUE_REVIEWED,
    ),
    "domain_admins": Remediation(
        summary=(
            "Keep Domain Admins as close to empty as the environment allows; every "
            "member is a full domain-compromise path."
        ),
        steps=(
            "Remove service accounts and day-to-day user accounts from the group.",
            "Move administrative work to per-tier admin accounts with just-in-time elevation.",
            "Add remaining members to Protected Users.",
        ),
        references=("Microsoft: Securing privileged access - tier model",),
        since=CATALOGUE_REVIEWED,
    ),
    "dump_smsa_password": Remediation(
        summary=(
            "Remove the principal's ability to read the standalone managed service "
            "account's password; reading it is equivalent to owning the account."
        ),
        steps=(
            "Re-point msDS-HostServiceAccount so only the intended host holds the sMSA.",
            "Where a person or group holds it, migrate the service to a gMSA scoped to "
            "the hosts that run it.",
        ),
        references=("Microsoft: Group and standalone managed service accounts",),
        since=CATALOGUE_REVIEWED,
    ),
    "gpo_control": Remediation(
        summary=(
            "Remove the write ACE on the Group Policy Object; whoever can edit a GPO "
            "runs code as SYSTEM on every computer the policy applies to."
        ),
        steps=(
            "In the Group Policy Management Console, open the GPO's Delegation tab and "
            "remove Edit settings / Edit, delete, modify security from every "
            "non-Tier-0 principal.",
            "Check the Advanced view for the same rights granted through a nested "
            "group, and for ownership held off Tier-0.",
            "Where the GPO links to the Domain Controllers OU or the domain root, "
            "treat its delegation as Tier-0 and restrict it to Tier-0 admins.",
            "Review the GPO's current contents before re-collecting: a write that has "
            "already been used leaves a scheduled task, a startup script or a "
            "Restricted Groups entry behind.",
        ),
        references=(
            "Microsoft: Delegating Group Policy administration",
            "MITRE ATT&CK T1484.001 - Domain Policy Modification: Group Policy",
        ),
        since=CATALOGUE_REVIEWED,
    ),
    "guest_account": Remediation(
        summary="Keep the built-in Guest account disabled.",
        steps=(
            "Disable Guest in Active Directory Users and Computers.",
            "Enforce it with the 'Accounts: Guest account status' security policy so a "
            "local re-enable does not survive.",
        ),
        references=("Microsoft: Security policy settings - Accounts",),
        since=CATALOGUE_REVIEWED,
    ),
    "krbtgt_password": Remediation(
        summary=(
            "Rotate the krbtgt password twice, waiting a full ticket lifetime between "
            "the two, so a stolen hash can no longer forge golden tickets."
        ),
        steps=(
            "Reset krbtgt once and let replication and the maximum ticket lifetime "
            "elapse (10 hours by default, plus replication latency).",
            "Reset it a second time to invalidate tickets signed with the previous key.",
            "Schedule the pair as a recurring maintenance task.",
        ),
        references=("MITRE ATT&CK T1558.001 - Golden Ticket",),
        since=CATALOGUE_REVIEWED,
    ),
    "laps": Remediation(
        summary=(
            "Review who can read LAPS passwords; every reader holds local "
            "administrator on the computers they can read."
        ),
        steps=(
            "Remove ReadLAPSPassword / All Extended Rights from principals that do not "
            "administer those computers.",
            "Scope the delegation per OU rather than domain-wide.",
        ),
        references=("Microsoft: Windows LAPS deployment and delegation",),
        since=CATALOGUE_REVIEWED,
    ),
    "missing_laps": Remediation(
        summary=(
            "Deploy LAPS to the computers without it; a shared local administrator "
            "password is what turns one compromised host into all of them."
        ),
        steps=(
            "Enrol the computers in Windows LAPS via Group Policy or Intune.",
            "Confirm the password attribute populates, then remove any legacy shared "
            "local admin account.",
        ),
        references=("Microsoft: Windows LAPS deployment and delegation",),
        since=CATALOGUE_REVIEWED,
    ),
    "ou_control": Remediation(
        summary=(
            "Remove the write ACE on the OU or Container; control of a container is "
            "control of the Tier-0 objects it holds and of any policy linked to it."
        ),
        steps=(
            "Open the OU/Container's Security tab, enable Advanced Features in ADUC, "
            "and remove GenericAll / GenericWrite / WriteDacl / WriteOwner / Owns from "
            "every non-Tier-0 principal.",
            "Check inheritance: the ACE is often inherited from the domain root or a "
            "parent OU rather than set on this container.",
            "Move Tier-0 objects into an OU whose delegation is Tier-0-only, and block "
            "inheritance on it.",
            "Confirm no GPO has been linked to the container since the ACE was granted.",
        ),
        references=(
            "Microsoft: Delegating administration by using OU objects",
            "MITRE ATT&CK T1222 - File and Directory Permissions Modification",
        ),
        since=CATALOGUE_REVIEWED,
    ),
    "privilege_escalation": Remediation(
        summary=(
            "Break the escalation chain at its shortest hop; the path is only as "
            "strong as the weakest edge on it."
        ),
        steps=(
            "Start with the hop closest to the Tier-0 asset and remove that right or membership.",
            "Remove local-administrator rights that computers hold over other computers.",
            "Re-run the analysis to confirm the chain no longer resolves.",
        ),
        references=("Microsoft: Securing privileged access - tier model",),
        since=CATALOGUE_REVIEWED,
    ),
    "protected_users": Remediation(
        summary=(
            "Put administrative accounts in Protected Users so their credentials "
            "cannot be delegated, cached or used with weak Kerberos encryption."
        ),
        steps=(
            "Add Tier-0 human accounts to Protected Users.",
            "Test first: members cannot use NTLM, DES/RC4, or unconstrained "
            "delegation, which breaks some legacy applications.",
        ),
        references=("Microsoft: Protected Users security group",),
        since=CATALOGUE_REVIEWED,
    ),
    "rbcd": Remediation(
        summary=(
            "Remove the resource-based constrained delegation configuration, or the "
            "write primitive that lets a principal create one."
        ),
        steps=(
            "Clear msDS-AllowedToActOnBehalfOfOtherIdentity on the target computer "
            "where the delegation is not intended.",
            "Remove the write ACE (GenericAll / GenericWrite / WriteDacl / WriteOwner / "
            "AddAllowedToAct) that lets the source principal set it.",
            "Check the raw ownership edges too: owner-implicit rights can grant the "
            "same write even when the post-processed edge is absent.",
        ),
        references=("MITRE ATT&CK T1134.001 - Token Impersonation",),
        since=CATALOGUE_REVIEWED,
    ),
    "read_gmsa_password": Remediation(
        summary=(
            "Restrict the gMSA's msDS-GroupMSAMembership to the hosts that run the "
            "service; a user or group in it can retrieve the password directly."
        ),
        steps=(
            "Re-scope PrincipalsAllowedToRetrieveManagedPassword to the computer "
            "accounts that run the service.",
            "Remove user accounts and broad groups from that list.",
        ),
        references=("Microsoft: Group and standalone managed service accounts",),
        since=CATALOGUE_REVIEWED,
    ),
    "sid_history": Remediation(
        summary=(
            "The account carries a populated sIDHistory, so every SID in that "
            "attribute lands in its logon token. Confirm the migration it came from, "
            "then clear it."
        ),
        steps=(
            "Read the sIDHistory attribute on the account and resolve each SID; a "
            "value pointing at a deleted object, or at a domain outside the current "
            "forest, is not a migration artefact.",
            "For a genuine migration that has completed, clear the attribute - "
            "there is no supported way to remove a single entry, and DSInternals or "
            "the ADMT cleanup wizard is the usual route.",
            "Treat a privileged SID in the history of an unprivileged account as an "
            "active persistence implant: rotate the account, audit the directory "
            "changes that wrote the attribute, and check every other principal.",
            "Enable SID Filtering on trusts where migration is finished, so a foreign "
            "history entry cannot be honoured at all.",
        ),
        references=(
            "Microsoft: Security considerations for trusts - SID filtering",
            "MITRE ATT&CK T1134.005 - Access Token Manipulation: SID-History Injection",
        ),
        since=CATALOGUE_REVIEWED,
    ),
    "spn_privileges": Remediation(
        summary=(
            "A privileged account with a service principal name is Kerberoastable: its "
            "password hash can be requested by any authenticated user."
        ),
        steps=(
            "Remove the SPN where the account does not actually host the service.",
            "Where it does, migrate the service to a gMSA so the password is machine "
            "-managed and 240 characters long.",
            "Remove the account from privileged groups; a service account rarely needs "
            "domain-wide rights.",
        ),
        references=("MITRE ATT&CK T1558.003 - Kerberoasting",),
        since=CATALOGUE_REVIEWED,
    ),
    "stale_accounts": Remediation(
        summary=(
            "Disable and then delete accounts that have not authenticated in months; "
            "an unused account is one nobody notices being used."
        ),
        steps=(
            "Disable the account and move it to a quarantine OU.",
            "Delete it after the retention window, once nothing has broken.",
            "For a stale privileged account, rotate the password before disabling it.",
        ),
        references=("Microsoft: Active Directory account lifecycle management",),
        since=CATALOGUE_REVIEWED,
    ),
    "stats": Remediation(
        summary=(
            "Inventory only - no action. The counts describe the collected graph and "
            "exist to tell an empty collection from a clean domain."
        ),
        steps=(
            "If the counts look far too low, re-run SharpHound with the collection "
            "methods you intended before trusting any other section.",
        ),
        references=("BloodHound CE: data collection with SharpHound",),
        since=CATALOGUE_REVIEWED,
    ),
    "sync_laps_password": Remediation(
        summary=(
            "Remove the principal's SyncLAPSPassword right; it grants the computer's "
            "local administrator password and therefore the host."
        ),
        steps=(
            "Remove the delegated read right on the LAPS password attribute for that principal.",
            "Scope LAPS password read per OU to the team that administers those hosts.",
        ),
        references=("Microsoft: Windows LAPS deployment and delegation",),
        since=CATALOGUE_REVIEWED,
    ),
    "tier_zero_reach": Remediation(
        summary=(
            "A non-Tier-0 principal reaches a Tier-0 asset in a few hops. Cut the "
            "shortest path first, then re-measure."
        ),
        steps=(
            "Read the chain and remove the single edge closest to the Tier-0 end.",
            "Prefer removing a rights grant over removing a group membership: the "
            "membership is usually load-bearing for something.",
            "Re-run the analysis; a two-hop path that becomes a four-hop one is "
            "progress, not a fix.",
        ),
        references=("Microsoft: Securing privileged access - tier model",),
        since=CATALOGUE_REVIEWED,
    ),
    "tier_zero_sessions": Remediation(
        summary=(
            "A Tier-0 credential was used on a lower-tier host, so that host now holds "
            "the credential. Stop the logon, then rotate."
        ),
        steps=(
            "Restrict Tier-0 accounts to Privileged Access Workstations with a logon "
            "-restriction GPO (Deny log on locally / through Remote Desktop).",
            "Rotate the exposed credential and treat the host as compromised.",
            "Add the account to Protected Users so its credential is not cached.",
        ),
        references=("Microsoft: Securing privileged access - PAW deployment",),
        since=CATALOGUE_REVIEWED,
    ),
    "unconstrained_delegation": Remediation(
        summary=(
            "Remove unconstrained delegation from anything that is not a domain "
            "controller; the host caches every TGT presented to it."
        ),
        steps=(
            "Clear the TRUSTED_FOR_DELEGATION flag on the account.",
            "Replace it with constrained or resource-based constrained delegation "
            "scoped to the services that are actually needed.",
            "Add sensitive accounts to Protected Users so their TGT cannot be cached "
            "even if a host is missed.",
        ),
        references=("MITRE ATT&CK T1550.003 - Pass the Ticket",),
        since=CATALOGUE_REVIEWED,
    ),
    "unsupported_os": Remediation(
        summary=(
            "The host runs a release past its last security update on every "
            "programme; it will not be patched again."
        ),
        steps=(
            "Upgrade or replace the host.",
            "Where neither is possible in the short term, isolate it at the network "
            "level and remove its privileged group memberships.",
            "For an ESU-only release, confirm the subscription is actually active - "
            "an unlicensed ESU host is unpatched.",
        ),
        references=("Microsoft: Windows lifecycle and Extended Security Updates",),
        since=CATALOGUE_REVIEWED,
    ),
    "weak_password_policy": Remediation(
        summary=(
            "Tighten the password settings that let an account keep a crackable "
            "secret indefinitely."
        ),
        steps=(
            "Clear DONT_EXPIRE_PASSWORD on human accounts and rotate the password.",
            "Clear DONT_REQ_PREAUTH so the account is not AS-REP roastable.",
            "Apply a fine-grained password policy to privileged accounts.",
        ),
        references=("Microsoft: Password policy recommendations",),
        since=CATALOGUE_REVIEWED,
    ),
}


def remediation_for_queries(queries: Iterable[str]) -> dict[str, Remediation]:
    """The catalogue restricted to ``queries``, in name order.

    Restricted rather than dumped whole: a report should carry guidance for the
    detections it actually ran, not a 25-entry appendix identical in every file.
    """
    return {name: REMEDIATIONS[name] for name in sorted(set(queries)) if name in REMEDIATIONS}
