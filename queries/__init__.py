"""BloodHound analysis queries module.

Importing this package triggers each module's :func:`register_query`
decorator side-effect, populating :mod:`queries._registry`.
"""

from queries._registry import all_queries, critical_queries, heavy_queries  # noqa: F401
from queries.acl_analysis import ACLAnalysisQuery  # noqa: F401
from queries.adcs import ADCSControlQuery, ADCSEscalationQuery  # noqa: F401
from queries.asrep_roast import ASRepRoastQuery  # noqa: F401
from queries.base import BaseQuery  # noqa: F401
from queries.constrained_delegation import ConstrainedDelegationQuery  # noqa: F401
from queries.dcsync import DCSyncQuery  # noqa: F401
from queries.domain_admins import DomainAdminsQuery  # noqa: F401
from queries.guest_account import GuestAccountQuery  # noqa: F401
from queries.krbtgt_password import KrbtgtPasswordQuery  # noqa: F401
from queries.laps import LAPSQuery  # noqa: F401
from queries.missing_laps import MissingLAPSQuery  # noqa: F401
from queries.privilege_escalation import HighPrivilegeChainQuery  # noqa: F401
from queries.protected_users import ProtectedUsersQuery  # noqa: F401
from queries.rbcd import RBCDQuery  # noqa: F401
from queries.read_secret import (  # noqa: F401
    DumpSMSAPasswordQuery,
    ReadGMSAPasswordQuery,
    SyncLAPSPasswordQuery,
)
from queries.spn_privileges import SPNPrivilegesQuery  # noqa: F401
from queries.stale_accounts import StaleAccountsQuery  # noqa: F401
from queries.stats import StatsQuery  # noqa: F401
from queries.tier_zero_reach import TierZeroReachQuery  # noqa: F401
from queries.tier_zero_sessions import TierZeroSessionsQuery  # noqa: F401
from queries.unconstrained_delegation import UnconstrainedDelegationQuery  # noqa: F401
from queries.unsupported_os import UnsupportedOSQuery  # noqa: F401
from queries.weak_password_policy import WeakPasswordPolicyQuery  # noqa: F401

__all__ = [
    "ACLAnalysisQuery",
    "ADCSControlQuery",
    "ADCSEscalationQuery",
    "ASRepRoastQuery",
    "BaseQuery",
    "ConstrainedDelegationQuery",
    "DCSyncQuery",
    "DomainAdminsQuery",
    "DumpSMSAPasswordQuery",
    "GuestAccountQuery",
    "HighPrivilegeChainQuery",
    "KrbtgtPasswordQuery",
    "LAPSQuery",
    "MissingLAPSQuery",
    "ProtectedUsersQuery",
    "RBCDQuery",
    "ReadGMSAPasswordQuery",
    "SPNPrivilegesQuery",
    "StaleAccountsQuery",
    "StatsQuery",
    "SyncLAPSPasswordQuery",
    "TierZeroReachQuery",
    "TierZeroSessionsQuery",
    "UnconstrainedDelegationQuery",
    "UnsupportedOSQuery",
    "WeakPasswordPolicyQuery",
    "all_queries",
    "critical_queries",
    "heavy_queries",
]
