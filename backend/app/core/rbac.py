from enum import Enum
from typing import Dict, FrozenSet


class RoleName(str, Enum):
    ADMIN = "admin"
    SECURITY_ENGINEER = "security_engineer"
    INCIDENT_RESPONDER = "incident_responder"
    THREAT_HUNTER = "threat_hunter"
    SOC_ANALYST = "soc_analyst"
    EXECUTIVE = "executive"


class Permission(str, Enum):
    VIEW_DASHBOARDS = "view_dashboards"
    SEARCH_INTELLIGENCE = "search_intelligence"
    ENRICH_TAG_INDICATORS = "enrich_tag_indicators"
    ENRICH_TAG_INDICATORS_LIMITED = "enrich_tag_indicators_limited"
    MANAGE_ALERTS = "manage_alerts"
    MANAGE_ALERTS_LIMITED = "manage_alerts_limited"
    MANAGE_INCIDENTS = "manage_incidents"
    MANAGE_INCIDENTS_LIMITED = "manage_incidents_limited"
    CREATE_HUNTS_EXPORT = "create_hunts_export"
    EXPORT_LIMITED = "export_limited"
    GENERATE_REPORTS = "generate_reports"
    CONFIGURE_FEEDS = "configure_feeds"
    MANAGE_USERS = "manage_users"
    VIEW_AUDIT_LOG = "view_audit_log"
    VIEW_AUDIT_LOG_LIMITED = "view_audit_log_limited"


# Exact PRD Section 11.2 Permission Matrix
ROLE_PERMISSIONS: Dict[RoleName, FrozenSet[Permission]] = {
    RoleName.ADMIN: frozenset(Permission),
    RoleName.SECURITY_ENGINEER: frozenset(
        {
            Permission.VIEW_DASHBOARDS,
            Permission.SEARCH_INTELLIGENCE,
            Permission.ENRICH_TAG_INDICATORS,
            Permission.MANAGE_ALERTS_LIMITED,
            Permission.CREATE_HUNTS_EXPORT,
            Permission.GENERATE_REPORTS,
            Permission.CONFIGURE_FEEDS,
            Permission.VIEW_AUDIT_LOG_LIMITED,
        }
    ),
    RoleName.INCIDENT_RESPONDER: frozenset(
        {
            Permission.VIEW_DASHBOARDS,
            Permission.SEARCH_INTELLIGENCE,
            Permission.ENRICH_TAG_INDICATORS,
            Permission.MANAGE_ALERTS,
            Permission.MANAGE_INCIDENTS,
            Permission.CREATE_HUNTS_EXPORT,
            Permission.GENERATE_REPORTS,
            Permission.VIEW_AUDIT_LOG_LIMITED,
        }
    ),
    RoleName.THREAT_HUNTER: frozenset(
        {
            Permission.VIEW_DASHBOARDS,
            Permission.SEARCH_INTELLIGENCE,
            Permission.ENRICH_TAG_INDICATORS_LIMITED,
            Permission.MANAGE_ALERTS_LIMITED,
            Permission.MANAGE_INCIDENTS_LIMITED,
            Permission.CREATE_HUNTS_EXPORT,
            Permission.GENERATE_REPORTS,
        }
    ),
    RoleName.SOC_ANALYST: frozenset(
        {
            Permission.VIEW_DASHBOARDS,
            Permission.SEARCH_INTELLIGENCE,
            Permission.ENRICH_TAG_INDICATORS,
            Permission.MANAGE_ALERTS,
            Permission.MANAGE_INCIDENTS_LIMITED,
            Permission.EXPORT_LIMITED,
            Permission.GENERATE_REPORTS,
        }
    ),
    RoleName.EXECUTIVE: frozenset(
        {
            Permission.VIEW_DASHBOARDS,
            Permission.GENERATE_REPORTS,
        }
    ),
}

PRIVILEGED_MFA_ROLES: FrozenSet[RoleName] = frozenset(
    {RoleName.ADMIN, RoleName.SECURITY_ENGINEER, RoleName.INCIDENT_RESPONDER}
)


def get_permissions_for_role(role: str) -> FrozenSet[Permission]:
    """Return the permission set for a role string."""
    try:
        role_enum = RoleName(role)
    except ValueError:
        return frozenset()
    return ROLE_PERMISSIONS.get(role_enum, frozenset())


def has_permission(role: str, required: Permission, allow_limited: bool = True) -> bool:
    """Check whether a role holds the required permission (or its limited equivalent)."""
    perms = get_permissions_for_role(role)
    if required in perms:
        return True
    if not allow_limited:
        return False
    limited_map = {
        Permission.ENRICH_TAG_INDICATORS: Permission.ENRICH_TAG_INDICATORS_LIMITED,
        Permission.MANAGE_ALERTS: Permission.MANAGE_ALERTS_LIMITED,
        Permission.MANAGE_INCIDENTS: Permission.MANAGE_INCIDENTS_LIMITED,
        Permission.CREATE_HUNTS_EXPORT: Permission.EXPORT_LIMITED,
        Permission.VIEW_AUDIT_LOG: Permission.VIEW_AUDIT_LOG_LIMITED,
    }
    limited = limited_map.get(required)
    return limited is not None and limited in perms
