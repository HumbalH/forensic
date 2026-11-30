"""Role policy: who may do what. Every decision names its rule and policy version."""

from dataclasses import dataclass
from enum import StrEnum

POLICY_VERSION = "2026.2"  # 2026.2: case membership became admin-only


class Role(StrEnum):
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"


class Permission(StrEnum):
    # System-wide: decided by the user's own role.
    USER_MANAGE = "user:manage"
    CONFIG_MANAGE = "config:manage"
    AUDIT_READ = "audit:read"
    CASE_CREATE = "case:create"
    # Adding people to a case or changing their case role. Admin only, so an analyst
    # cannot widen access to evidence they hold.
    CASE_MANAGE_MEMBERS = "case:manage_members"
    # Per-case: decided by the user's effective role on that case.
    CASE_READ = "case:read"
    EVIDENCE_READ = "evidence:read"
    EVIDENCE_UPLOAD = "evidence:upload"
    EVIDENCE_VERIFY = "evidence:verify"
    CUSTODY_READ = "custody:read"
    CUSTODY_TRANSFER = "custody:transfer"
    NOTE_READ = "note:read"
    NOTE_SEAL = "note:seal"
    REPORT_EXPORT = "report:export"


# Admins run the system and review it, but cannot handle evidence or read sealed
# notes. That separation means no single account can both alter and audit a case.
_GRANTS: dict[Role, frozenset[Permission]] = {
    Role.ADMIN: frozenset(
        {
            Permission.USER_MANAGE,
            Permission.CONFIG_MANAGE,
            Permission.AUDIT_READ,
            Permission.CASE_CREATE,
            Permission.CASE_MANAGE_MEMBERS,
            Permission.CASE_READ,
            Permission.EVIDENCE_READ,
            Permission.EVIDENCE_VERIFY,
            Permission.CUSTODY_READ,
            Permission.REPORT_EXPORT,
        }
    ),
    Role.ANALYST: frozenset(
        {
            Permission.CASE_CREATE,
            Permission.CASE_READ,
            Permission.EVIDENCE_READ,
            Permission.EVIDENCE_UPLOAD,
            Permission.EVIDENCE_VERIFY,
            Permission.CUSTODY_READ,
            Permission.CUSTODY_TRANSFER,
            Permission.NOTE_READ,
            Permission.NOTE_SEAL,
            Permission.REPORT_EXPORT,
        }
    ),
    Role.VIEWER: frozenset(
        {
            Permission.CASE_READ,
            Permission.EVIDENCE_READ,
            Permission.CUSTODY_READ,
        }
    ),
}


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    rule: str
    reason: str
    policy_version: str = POLICY_VERSION


def decide(role: str | None, permission: Permission) -> PolicyDecision:
    """Decide whether a role holds a permission. Anything unrecognised is denied."""
    if role is None:
        return PolicyDecision(
            False, "policy.deny.no_role", f"No role is held for {permission.value}."
        )
    try:
        known_role = Role(role)
    except ValueError:
        return PolicyDecision(False, "policy.deny.unknown_role", "The role is not recognised.")

    if permission in _GRANTS[known_role]:
        return PolicyDecision(
            True,
            "policy.allow.role_grant",
            f"The {known_role.value} role holds {permission.value}.",
        )
    return PolicyDecision(
        False,
        "policy.deny.role_lacks_permission",
        f"The {known_role.value} role does not hold {permission.value}.",
    )


def effective_case_role(account_role: str, case_role: str | None) -> str | None:
    """Work out the role a user acts with on one case.

    Admins keep their admin role. Everyone else needs a membership, and it can
    never raise them above their account role: a viewer account listed as an
    analyst on a case still acts as a viewer.
    """
    if account_role == Role.ADMIN:
        return Role.ADMIN.value
    if case_role is None:
        return None
    if account_role == Role.VIEWER:
        return Role.VIEWER.value
    return case_role


def permissions_for(role: str) -> list[str]:
    """List what a role can do, for display. Enforcement always goes through decide()."""
    try:
        return sorted(permission.value for permission in _GRANTS[Role(role)])
    except ValueError:
        return []
