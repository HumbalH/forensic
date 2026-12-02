import pytest

from security_engine.policy import (
    POLICY_VERSION,
    Permission,
    Role,
    decide,
    effective_case_role,
    permissions_for,
)

# Written out in full on purpose, so changing a grant means changing this test too.
EXPECTED = {
    Role.ADMIN: {
        "user:manage", "config:manage", "audit:read", "case:create", "case:manage_members",
        "case:read",
        "evidence:read", "evidence:verify", "custody:read", "report:export",
    },
    Role.ANALYST: {
        "case:create", "case:read", "evidence:read", "evidence:upload", "evidence:verify",
        "custody:read", "custody:transfer", "note:read", "note:seal", "report:export",
    },
    Role.VIEWER: {"case:read", "evidence:read", "custody:read"},
}  # fmt: skip


@pytest.mark.parametrize("role", list(Role))
@pytest.mark.parametrize("permission", list(Permission))
def test_full_permission_matrix(role, permission):
    decision = decide(role.value, permission)
    assert decision.allowed == (permission.value in EXPECTED[role])
    assert decision.policy_version == POLICY_VERSION
    assert decision.rule.startswith("policy.allow" if decision.allowed else "policy.deny")
    assert permission.value in decision.reason


def test_admin_cannot_touch_evidence_or_sealed_notes():
    for permission in (Permission.EVIDENCE_UPLOAD, Permission.CUSTODY_TRANSFER, Permission.NOTE_READ):
        assert not decide("admin", permission).allowed


def test_no_role_is_denied():
    decision = decide(None, Permission.CASE_READ)
    assert not decision.allowed and decision.rule == "policy.deny.no_role"


@pytest.mark.parametrize("role", ["root", "", "ADMIN", "admin ", "viewer;drop"])
def test_unknown_roles_are_denied(role):
    decision = decide(role, Permission.CASE_READ)
    assert not decision.allowed and decision.rule == "policy.deny.unknown_role"


@pytest.mark.parametrize(
    ("account_role", "case_role", "expected"),
    [
        ("admin", None, "admin"),
        ("admin", "viewer", "admin"),
        ("analyst", "analyst", "analyst"),
        ("analyst", "viewer", "viewer"),
        ("analyst", None, None),
        ("viewer", "viewer", "viewer"),
        ("viewer", None, None),
        # A membership must not raise someone above their account role.
        ("viewer", "analyst", "viewer"),
    ],
)
def test_effective_case_role(account_role, case_role, expected):
    assert effective_case_role(account_role, case_role) == expected


def test_permissions_for_lists_grants_only():
    assert set(permissions_for("viewer")) == EXPECTED[Role.VIEWER]
    assert permissions_for("root") == []
