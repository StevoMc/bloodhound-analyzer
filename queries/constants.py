"""Constants shared between query modules.

Centralizing these regexes prevents subtle drift between modules that all
need to identify "privileged" SIDs and "interesting" group names.
"""

import re

# Allow-list for the --domain filter before it is interpolated into Cypher in
# ``queries/base.py`` (CWE-89 defense-in-depth, regardless of downstream
# quoting). Single-sourced here so ``cli.py`` (parse-time validation) and
# ``queries/base.py`` (library-caller re-validation) share one object and cannot
# drift apart. Call sites use ``.fullmatch()`` deliberately: ``$`` also matches
# *before* a trailing newline, so ``re.match`` would accept "CORP.LOCAL\n".
DOMAIN_FILTER_RE = re.compile(r"^[A-Za-z0-9._-]+$")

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

# Domain Controllers group SID. The bounded prefix tolerates a domain-prefixed
# objectid (`CORP.LOCAL-S-1-5-…`) at the DNS name length cap without adding an
# unbounded `.*` — see docs/worst-case-bounds.md for the cost-class accounting.
DC_GROUP_SID_RE = r".{0,253}S-1-5-.*-516"


def _is_dc(alias: str) -> str:
    """Cypher predicate: does BloodHound itself say computer ``alias`` is a DC?

    The SECOND of two independent Domain-Controller signals, and neither is
    complete on its own — which is why every call site ORs the two rather than
    swapping one for the other:

    * membership of the RID-516 Domain Controllers group
      (:data:`DC_GROUP_SID_RE`) is missing whenever SharpHound did not collect
      that ``MemberOf`` edge — measured on a real engagement, ALL FOUR real DCs
      lacked it and were scored ``high`` as "not a DC";
    * ``isdc`` is BloodHound's own boolean on the Computer node, and on the
      reference graph ``DC02.PHANTOM.CORP`` carries the -516 membership while
      ``isdc`` is not true.

    ``coalesce(..., false)``, never a bare ``isdc = TRUE``: ``isdc`` is a
    tri-state and Cypher's three-valued logic turns ``NULL`` into a filtered-out
    row on BOTH sides of an ``OR``/``NOT (…)`` partition — an uncollected
    ``isdc`` would then drop the computer from the DC section *and* the non-DC
    section, losing the finding entirely. ``primaryGroupID`` is not a third
    signal: it is present on 0 of 34 reference computers.

    Built from literal Cypher text only, so a caller precomputes it at module
    scope and interpolates that constant, keeping ``tests/test_base_query.py``
    D9 green.
    """
    return f"coalesce({alias}.isdc, false) = true"


# Pre-Windows 2000 / well-known token holders.
WELL_KNOWN_SIDS_RE = r"(?i).*S-1-5.*(-4|-9|-15)"

# Leaf well-known / pseudo-principal SIDs behind ``BUILTIN_NOISE_NAMES_RE`` —
# the universal principals AD assigns ACLs to but that are never actionable as
# attacker-controlled. SharpHound stores these with an ENGLISH ``name`` (e.g.
# ``EVERYONE@PHANTOM.CORP``) but a domain-prefixed ``objectid`` of the form
# ``<DOMAIN>-<SID>`` (``PHANTOM.CORP-S-1-1-0``), so a ``$``-anchored SID-SUFFIX
# match on the unforgeable ``objectid`` is the locale-independent key a
# localized (e.g. German) DC cannot defeat by translating the ``name``.
#
# ``S-1-5-9`` (Enterprise Domain Controllers) is included so this set stays a
# SUPERSET of ``WELL_KNOWN_SIDS_RE`` (-4/-9/-15): -4 == ``S-1-5-4`` (Interactive),
# -9 == ``S-1-5-9``, -15 == ``S-1-5-15`` (This Organization) are all present, so
# no exclusion the -4/-9/-15 matcher makes on an AD graph is dropped.
WELL_KNOWN_NOISE_SIDS = (
    "S-1-1-0",  # Everyone
    "S-1-3-0",  # Creator Owner
    "S-1-5-2",  # Network
    "S-1-5-4",  # Interactive (WELL_KNOWN_SIDS_RE -4)
    "S-1-5-7",  # Anonymous
    "S-1-5-9",  # Enterprise Domain Controllers (WELL_KNOWN_SIDS_RE -9)
    "S-1-5-10",  # Principal Self
    "S-1-5-11",  # Authenticated Users
    "S-1-5-15",  # This Organization (WELL_KNOWN_SIDS_RE -15)
    "S-1-5-18",  # Local System
    "S-1-5-19",  # Local Service
    "S-1-5-20",  # Network Service
    "S-1-5-65-1",  # This Organization Certificate
)

# ``=~`` predicate body keyed on the SID tail. The trailing ``$`` is
# LOAD-BEARING: it disambiguates SIDs that are prefixes of one another
# (``S-1-5-2`` vs ``S-1-5-20``, ``S-1-5-1x``, ``S-1-5-9`` vs a RID ending in 9)
# and keeps an ordinary domain RID (``…-1104``) from matching. Plain
# alternation is safe because every alternative is fully ``S-1-…``-qualified,
# so no bare RID number collides — verified in ``tests/test_constants_regex``.
# The ``(?i)`` is at the START, so unlike ``DOMAIN_ADMIN_RIDS_RE`` /
# ``KRBTGT_RID_RE`` this one IS Python-``re``-compilable.
WELL_KNOWN_NOISE_SID_RE = "(?i).*(" + "|".join(WELL_KNOWN_NOISE_SIDS) + ")$"


def _wellknown_noise(alias: str) -> str:
    """Cypher predicate: does ``alias``'s ``objectid`` end in a well-known noise
    SID?

    Built solely from the module constant above, so it carries no AD-derived
    text: a caller precomputes it at module scope and interpolates that
    constant, keeping ``tests/test_base_query.py`` D9 green. The positive
    (matches-noise) form; exclusion call sites wrap it as ``NOT (...)``.
    """
    return f'coalesce({alias}.objectid, "") =~ "{WELL_KNOWN_NOISE_SID_RE}"'


# Names of high-privilege Exchange / DNS groups that should be treated as
# admin-tier.
#
# This stays NAME-based (not RID-based) on purpose: these are product-installer
# groups (Exchange setup, the DNS server role) with NO fixed well-known RID —
# each install assigns a variable domain RID, so there is no unforgeable SID tail
# to key on the way ``PRIVILEGED_RIDS_RE`` does for the built-ins. On the live
# graph DnsAdmins / Exchange Windows Permissions / Exchange Trusted Subsystem /
# Exchange-Admins ARE ``:Tag_Tier_Zero``-tagged, so the ``_is_tier0`` tag
# backstop now excludes them locale-independently; but Organization Management
# and Exchange Servers carry NO tag (and no fixed RID), so their NAME is the only
# key left for those two. Installer group names are not AD-localized in practice
# (unlike the built-in ``Domain Admins`` a DC translates), so the residual
# locale risk from keeping the name fallback is low.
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
    # SharpHound records the anonymous principal as ``ANONYMOUS@…`` (S-1-5-7),
    # not ``ANONYMOUS LOGON@…`` — the old string matched 0 live nodes and let
    # Anonymous leak past this filter. The SID backstop (S-1-5-7) covers it too.
    "ANONYMOUS@.*",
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

# Bolt parameter names for the operator's ``--tier0`` / ``--owned-from-file``
# override lists and the ``--row-cap`` bound. ``BaseQuery.run_query`` binds all
# of them; the predicates below name them as LITERAL Cypher text, so no
# AD-derived (or operator-derived) value is ever interpolated and the D9 sweep
# stays green.
#
# The two SID lists are ADDITIVE ONLY, and structurally so: each appears
# exactly once, as one more ``OR`` arm beside BloodHound's own markings. A list
# can therefore add a principal to the Tier-0 / owned set and can never remove
# one the graph already marks — which matters because these lists can come from
# a repo-committed file a second party edits, and a subtractive override would
# let that file hide a real finding.
TIER0_SIDS_PARAM = "tier0_sids"
OWNED_SIDS_PARAM = "owned_sids"
ROW_CAP_PARAM = "row_cap"
DOMAIN_PARAM = "domain"
# The SID prefix arm of the domain selector (``queries/base.py``). Bound
# only when ``--domain`` resolved to a :Domain node's ``objectid``, and only
# ever as a Bolt parameter: an empty value here would make ``STARTS WITH``
# match every node that has an ``objectid`` at all.
DOMAIN_SID_PREFIX_PARAM = "domain_sid_prefix"


def _sid_override(alias: str, parameter: str) -> str:
    """Cypher predicate: is ``alias``'s objectid in an operator override list?

    ``coalesce(..., '')`` and not a bare property read: an uncollected
    ``objectid`` is NULL, and ``NULL IN $list`` is NULL rather than false, which
    Cypher's three-valued logic then propagates through ``NOT (...)`` so the
    node drops out of BOTH sides of an include/exclude partition — the same
    trap :func:`_is_dc` documents. With the coalesce an empty list is a plain
    ``false``, so an unused override changes no plan and no result.
    """
    return f"coalesce({alias}.objectid, '') IN ${parameter}"


def _is_tier0(alias: str) -> str:
    """Cypher predicate: is node ``alias`` a Tier-0 principal?

    A node is Tier-0 when it carries the BloodHound CE ``:Tag_Tier_Zero`` node
    label, when BHE has tagged it (``system_tags`` CONTAINS the tag string —
    ``CONTAINS`` not equality, the field holds several tags), or when its
    ``objectid`` RID is a built-in Tier-0 group (512/519/544), or when the
    operator listed its SID in ``--tier0``. The label is the CE-native
    representation (verified identical to the ``admin_tier_0`` tag on the live
    graph); the RID fallback keys on the unforgeable SID tail, so a renamed or
    localized ``name`` cannot hide the target. The override is the last ``OR``
    arm and nothing else changes, so it can only ever ADD to what BloodHound
    already marks.

    Built solely from the two module constants above plus the literal label, so
    a value it produces carries no AD-derived text: a caller precomputes it at
    module scope and interpolates that constant, keeping
    ``tests/test_base_query.py`` D9 green.
    """
    return (
        f"{alias}:Tag_Tier_Zero "
        f"OR coalesce({alias}.system_tags, '') CONTAINS '{TIER0_SYSTEM_TAG}' "
        f"OR coalesce({alias}.objectid, '') =~ '{DOMAIN_ADMIN_RIDS_RE}' "
        f"OR {_sid_override(alias, TIER0_SIDS_PARAM)}"
    )


# BloodHound Community Edition records an "owned" principal as a node LABEL
# ``:Tag_Owned`` — NOT the legacy ``owned = true`` property BloodHound Legacy
# used. A CE graph carries ``owned`` as a property on zero nodes, so every read
# that keyed on the property alone silently never fired. The single source of
# truth for the label name; :func:`_is_owned` below is the one widened predicate
# every positive owned read uses, so the label is a literal there and never an
# interpolated value (interpolating one would trip the D9 no-AD-value-in-Cypher
# invariant).
OWNED_TAG_LABEL = "Tag_Owned"


def _is_owned(alias: str) -> str:
    """Cypher predicate: is node ``alias`` owned?

    The CE label, the legacy property, and the operator's ``--owned-from-file``
    SID list, in that order — a superset, never a filter. Every call site is a
    RETURN column or a positive flag test: the override deliberately does not
    reach the one *negative* owned predicate in the tree
    (``privilege_escalation``'s "admin path to an un-owned computer"), because
    a list that can be supplied by a repo-committed file must not be able to
    make rows disappear from a detection.

    Built solely from module constants and literal Cypher, so a caller
    precomputes it at module scope and interpolates that constant (D9-safe).
    """
    return (
        f"({alias}:{OWNED_TAG_LABEL} OR coalesce({alias}.owned, false) = true "
        f"OR {_sid_override(alias, OWNED_SIDS_PARAM)})"
    )


# ACEs that let a principal rewrite or take over a NON-principal directory
# object — a GPO, an OU, a Container. Shared by ``gpo_control`` and
# ``ou_control`` so the two cannot drift into disagreeing about what "write
# control" means; the same six edge types ``acl_analysis`` treats as object
# control over a principal.
#
# The ``*Raw`` variants (``OwnsRaw`` / ``WriteOwnerRaw``) are deliberately
# ABSENT. ``rbcd`` needs them because BloodHound's owner-rights post-processing
# drops the exploitable ``Owns``/``WriteOwner`` edge where owner-implicit rights
# are blocked — but only together with a per-pair collapse, since on a real
# graph the Raw and non-Raw pair sets are identical and adding them without the
# collapse doubles every row for zero coverage. Neither container query
# collapses pairs, so adding a Raw edge type here needs that work first.
WRITE_CONTROL_EDGES = (
    "GenericAll",
    "GenericWrite",
    "WriteDacl",
    "WriteOwner",
    "Owns",
    "AllExtendedRights",
)

# Pipe-joined alternation for a Cypher ``[:a|b|c]`` relationship pattern.
# CYPHER-only: a relationship-type list, not a Python regex.
WRITE_CONTROL_EDGES_RE = "|".join(WRITE_CONTROL_EDGES)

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
