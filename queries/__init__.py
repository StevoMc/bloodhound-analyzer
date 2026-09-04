"""BloodHound analysis queries module.

Importing this package triggers each module's :func:`register_query`
decorator side-effect, populating :mod:`queries._registry`.
"""

from queries._registry import all_queries, critical_queries, heavy_queries
from queries.acl_analysis import ACLAnalysisQuery
from queries.adcs import ADCSControlQuery, ADCSEscalationQuery, ADCSGoldenCertQuery
from queries.asrep_roast import ASRepRoastQuery
from queries.base import BaseQuery
from queries.constrained_delegation import ConstrainedDelegationQuery
from queries.dcsync import DCSyncQuery
from queries.dnsadmins_members import DNSAdminsMembersQuery
from queries.domain_admins import DomainAdminsQuery
from queries.gpo_control import GPOControlQuery
from queries.guest_account import GuestAccountQuery
from queries.krbtgt_password import KrbtgtPasswordQuery
from queries.laps import LAPSQuery
from queries.missing_laps import MissingLAPSQuery
from queries.ou_control import OUControlQuery
from queries.privilege_escalation import HighPrivilegeChainQuery
from queries.protected_users import ProtectedUsersQuery
from queries.rbcd import RBCDQuery
from queries.read_secret import (
    DumpSMSAPasswordQuery,
    ReadGMSAPasswordQuery,
    SyncLAPSPasswordQuery,
)
from queries.sid_history import SIDHistoryQuery
from queries.spn_privileges import SPNPrivilegesQuery
from queries.stale_accounts import StaleAccountsQuery
from queries.stats import StatsQuery
from queries.tier_zero_reach import TierZeroReachQuery
from queries.tier_zero_sessions import TierZeroSessionsQuery
from queries.unconstrained_delegation import UnconstrainedDelegationQuery
from queries.unsupported_os import UnsupportedOSQuery
from queries.weak_password_policy import WeakPasswordPolicyQuery

__all__ = [
    "ACLAnalysisQuery",
    "ADCSControlQuery",
    "ADCSEscalationQuery",
    "ADCSGoldenCertQuery",
    "ASRepRoastQuery",
    "BaseQuery",
    "ConstrainedDelegationQuery",
    "DCSyncQuery",
    "DNSAdminsMembersQuery",
    "DomainAdminsQuery",
    "DumpSMSAPasswordQuery",
    "GPOControlQuery",
    "GuestAccountQuery",
    "HighPrivilegeChainQuery",
    "KrbtgtPasswordQuery",
    "LAPSQuery",
    "MissingLAPSQuery",
    "OUControlQuery",
    "ProtectedUsersQuery",
    "RBCDQuery",
    "ReadGMSAPasswordQuery",
    "SIDHistoryQuery",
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
