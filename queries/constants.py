"""Constants shared between query modules.

Centralizing these regexes prevents subtle drift between modules that all
need to identify "privileged" SIDs and "interesting" group names.
"""

# Built-in privileged group RIDs (Domain Admins, Schema Admins, Enterprise
# Admins, Administrators, Backup Operators, Print Operators, Server
# Operators, Account Operators).
PRIVILEGED_RIDS_RE = r"(?i).*S-1-5-.*-(512|516|518|519|520|544|548|549|551|553)"

# RIDs used to identify Domain Controllers (Domain Admins / Domain Controllers
# / Administrators).
#
# CYPHER/JAVA-REGEX ONLY. The inline `(?i)` here is not at the start of the
# expression, which Neo4j's Java-backed `=~` accepts but Python's `re` module
# rejects with "global flags not at the start of the expression". Never pass
# this to `re.compile()` / `re.match()` etc. — interpolate it into a Cypher
# `=~` string only, the way the existing call sites do. Reordering the
# `(?i)` needs a live-DB A/B first; do not "fix" the string in place.
DOMAIN_ADMIN_RIDS_RE = r".*(?i)S-1-5-.*-(512|519|544)"

# Domain Controllers group SID.
DC_GROUP_SID_RE = r"S-1-5-.*-516"

# Pre-Windows 2000 / well-known token holders.
WELL_KNOWN_SIDS_RE = r"(?i).*S-1-5.*(-4|-9|-15)"

# Names of high-privilege Exchange / DNS groups that should be treated as
# admin-tier.
PRIVILEGED_GROUP_NAMES_RE = (
    "EXCHANGE WINDOWS PERMISSIONS@.*",
    "EXCHANGE ORGANIZATION ADMINISTRATORS@.*",
    "EXCHANGE SERVERS@.*",
    "EXCHANGE ENTERPRISE SERVERS@.*",
    "ORGANIZATION MANAGEMENT@.*",
    "DNSADMINS@.*",
)

# Built-in / well-known token holders that AD assigns ACLs to but which are
# never actionable as attacker-controlled principals. Excluded from ACL noise
# output.
BUILTIN_NOISE_NAMES_RE = (
    "EVERYONE@.*",
    "AUTHENTICATED USERS@.*",
    "INTERACTIVE@.*",
    "ANONYMOUS LOGON@.*",
    "NETWORK@.*",
    "NETWORK SERVICE@.*",
    "LOCAL SERVICE@.*",
    "SYSTEM@.*",
    "THIS ORGANIZATION@.*",
    "THIS ORGANIZATION CERTIFICATE@.*",
    "NT AUTHORITY@.*",
    "BUILTIN@.*",
    "CREATOR OWNER@.*",
    "SELF@.*",
)

# RID suffix for the krbtgt account (always present, always has SPN-like
# attributes; not actionable as a finding).
#
# CYPHER/JAVA-REGEX ONLY. The inline `(?i)` here is not at the start of the
# expression, which Neo4j's Java-backed `=~` accepts but Python's `re` module
# rejects with "global flags not at the start of the expression". Never pass
# this to `re.compile()` / `re.match()` etc. — interpolate it into a Cypher
# `=~` string only, the way the existing call sites do. Reordering the
# `(?i)` needs a live-DB A/B first; do not "fix" the string in place.
KRBTGT_RID_RE = r".*(?i)S-1-5-.*-502$"

# BloodHound sometimes records bogus near-epoch lastlogontimestamp values
# (e.g. 1, or values resulting in renderings like "6432 days ago" / year 2008
# for accounts that effectively never logged in). Anything before 2000-01-01
# (Unix epoch 946684800) is treated as "never logged in" since AD did not
# meaningfully exist before then in customer environments.
MIN_VALID_LASTLOGON_TS = 946684800

# ACL edge types that, when discovered against a non-admin source, are
# directly equivalent to domain compromise and should be visually surfaced
# as CRITICAL rather than informational.
CRITICAL_ACL_EDGES = frozenset(
    {
        "DCSync",
        "GetChangesAll",
        "GetChanges",
        "AddAllowedToAct",
        "AllExtendedRights",
        "AddKeyCredentialLink",
        "ReadGMSAPassword",
    }
)

# BloodHound Enterprise stamps Tier-0 ("admin tier 0") principals with this
# token inside the space/comma-separated ``system_tags`` string. Matched with
# ``CONTAINS`` — never equality — since the field can hold several tags.
TIER0_SYSTEM_TAG = "admin_tier_0"


def _is_tier0(alias: str) -> str:
    """Cypher predicate: is node ``alias`` a Tier-0 principal?

    A node is Tier-0 when BHE has tagged it (``system_tags`` CONTAINS the
    tag string — ``CONTAINS`` not equality, the field holds several tags)
    or when its ``objectid`` RID is a built-in Tier-0 group (512/519/544).
    The RID fallback keys on the unforgeable SID tail, so a renamed or
    localized ``name`` cannot hide the target.

    Built solely from the two module constants above, so a value it produces
    carries no AD-derived text: a caller precomputes it at module scope and
    interpolates that constant, keeping ``tests/test_base_query.py`` D9 green.
    """
    return (
        f"coalesce({alias}.system_tags, '') CONTAINS '{TIER0_SYSTEM_TAG}' "
        f"OR coalesce({alias}.objectid, '') =~ '{DOMAIN_ADMIN_RIDS_RE}'"
    )


# BloodHound Community Edition records an "owned" principal as a node LABEL
# ``:Tag_Owned`` — NOT the legacy ``owned = true`` property BloodHound Legacy
# used. A CE graph carries ``owned`` as a property on zero nodes, so every read
# that keyed on the property alone silently never fired. The single source of
# truth for the label name; every owned read is widened to the superset
# ``(<alias>:Tag_Owned OR coalesce(<alias>.owned, false) = true)`` so it fires
# on both representations. The query modules spell that predicate inline as
# LITERAL Cypher text (the label is a literal, never an interpolated value —
# interpolating one would trip the D9 no-AD-value-in-Cypher invariant).
OWNED_TAG_LABEL = "Tag_Owned"

# Edges an attacker can traverse to escalate privilege or move laterally toward
# a Tier-0 principal. ``MemberOf`` is included so a control edge can extend
# through group membership to reach Tier-0; a path built *only* of ``MemberOf``
# is existing group membership rather than an attack, and the caller excludes
# that case separately (``any(rel ... type(rel) <> 'MemberOf')``).
ESCALATION_EDGES = (
    "AdminTo",
    "CanRDP",
    "CanPSRemote",
    "ExecuteDCOM",
    "AllowedToDelegate",
    "AllowedToAct",
    "AddMember",
    "AddSelf",
    "GenericAll",
    "GenericWrite",
    "WriteDacl",
    "WriteOwner",
    "Owns",
    "ForceChangePassword",
    "AddKeyCredentialLink",
    "WriteSPN",
    "ReadGMSAPassword",
    "SyncLAPSPassword",
    "HasSIDHistory",
    "DCSync",
    "GetChanges",
    "GetChangesAll",
    "MemberOf",
)

# Pipe-joined alternation for a Cypher variable-length relationship pattern,
# e.g. ``-[:AdminTo|CanRDP|...|MemberOf*1..3]->``. CYPHER-only: this is a
# relationship-type alternation for ``=~``-free ``[:a|b|c]`` syntax, not a
# Python regex.
ESCALATION_EDGES_RE = "|".join(ESCALATION_EDGES)
