import re
from uuid import UUID

import pytest
from fastapi.openapi.utils import get_openapi

from tests.conftest import CASE_ID, OTHER_CASE_ID

PUBLIC_ROUTES = {
    ("GET", "/api/v1/health"),
    ("GET", "/api/v1/health/ready"),
    ("POST", "/api/v1/auth/login"),
}
ZERO_ID = "00000000-0000-0000-0000-000000000000"
CASE = f"/api/v1/cases/{CASE_ID}"
OTHER_CASE = f"/api/v1/cases/{OTHER_CASE_ID}"
EVIDENCE = f"{CASE}/evidence/{ZERO_ID}"


def _all_routes(app):
    schema = get_openapi(title="routes", version="0", routes=app.routes)
    routes = [
        (method.upper(), path)
        for path, operations in schema["paths"].items()
        for method in operations
    ]
    # Guards the sweeps below: looping over nothing would pass without checking anything.
    assert len(routes) >= 15
    return routes


def _fill_path(path):
    return re.sub(r"\{chunk_index\}", "0", re.sub(r"\{\w+_id\}", ZERO_ID, path))


def test_every_route_needs_a_session_unless_explicitly_public(app, client):
    """Catches a new route being added outside the protected router."""
    for method, path in _all_routes(app):
        if (method, path) in PUBLIC_ROUTES:
            continue
        response = client.request(method, _fill_path(path))
        assert response.status_code == 401, f"{method} {path} returned {response.status_code}"


def test_public_route_list_is_not_stale(app):
    assert PUBLIC_ROUTES <= set(_all_routes(app))


def test_every_state_changing_route_needs_csrf(app, login):
    """A signed-in user with no CSRF header must be stopped before any role logic."""
    client = login("analyst1")
    del client.headers["X-CSRF-Token"]
    for method, path in _all_routes(app):
        if method == "GET" or (method, path) in PUBLIC_ROUTES:
            continue
        response = client.request(method, _fill_path(path))
        assert response.json()["error"]["code"] == "CSRF_FAILED", f"{method} {path}"


@pytest.mark.parametrize(
    ("username", "method", "path", "status"),
    [
        # Audit log: admin only.
        ("admin1", "GET", "/api/v1/audit/events", 200),
        ("analyst1", "GET", "/api/v1/audit/events", 403),
        ("viewer1", "GET", "/api/v1/audit/events", 403),
        ("admin1", "GET", "/api/v1/audit/verify", 200),
        ("analyst1", "GET", "/api/v1/audit/verify", 403),
        # User management: admin only.
        ("admin1", "POST", "/api/v1/admin/users", 422),
        ("analyst1", "POST", "/api/v1/admin/users", 403),
        ("viewer1", "POST", "/api/v1/admin/users", 403),
        # Case creation: never a viewer.
        ("analyst1", "POST", "/api/v1/cases", 422),
        ("viewer1", "POST", "/api/v1/cases", 403),
        # Reading: any member, plus admins.
        ("viewer1", "GET", CASE, 200),
        ("analyst1", "GET", CASE, 200),
        ("admin1", "GET", CASE, 200),
        # Handling evidence: analysts only, not viewers or admins.
        ("analyst1", "POST", f"{CASE}/evidence", 422),
        ("viewer1", "POST", f"{CASE}/evidence", 403),
        ("admin1", "POST", f"{CASE}/evidence", 403),
        ("analyst1", "POST", f"{EVIDENCE}/custody", 422),
        ("viewer1", "POST", f"{EVIDENCE}/custody", 403),
        ("admin1", "POST", f"{EVIDENCE}/custody", 403),
        # Sealed notes: analysts only, not even admins.
        ("analyst1", "GET", f"{EVIDENCE}/notes", 200),
        ("viewer1", "GET", f"{EVIDENCE}/notes", 403),
        ("admin1", "GET", f"{EVIDENCE}/notes", 403),
        # Verification history: anyone who can read the evidence.
        ("viewer1", "GET", f"{EVIDENCE}/verifications", 200),
        ("analyst1", "GET", f"{EVIDENCE}/verifications", 200),
        ("admin1", "GET", f"{EVIDENCE}/verifications", 200),
        ("analyst2", "GET", f"{EVIDENCE}/verifications", 403),
        # Reports: never a viewer.
        ("analyst1", "GET", f"{CASE}/report", 200),
        ("admin1", "GET", f"{CASE}/report", 200),
        ("viewer1", "GET", f"{CASE}/report", 403),
    ],
)
def test_role_matrix_over_http(login, username, method, path, status):
    assert login(username).request(method, path).status_code == status


def test_non_member_is_denied_exactly_like_a_missing_case(login):
    client = login("analyst2")
    real_case = client.get(CASE)  # exists, but analyst2 is not a member
    missing_case = client.get(OTHER_CASE)
    assert real_case.status_code == missing_case.status_code == 403

    def stable(response):
        error = dict(response.json()["error"])
        del error["request_id"]
        return error

    assert stable(real_case) == stable(missing_case)


def test_member_of_one_case_cannot_reach_another(login):
    assert login("analyst1").get(OTHER_CASE).status_code == 403


def test_viewer_account_is_not_raised_by_an_analyst_membership(login, repository):
    viewer_id = repository.users["viewer1"].id
    repository.case_roles[(CASE_ID, viewer_id)] = "analyst"
    assert login("viewer1").post(f"{CASE}/evidence").status_code == 403


def test_denial_is_generic_and_audited_with_its_rule(login, repository):
    response = login("viewer1").get("/api/v1/audit/events")
    assert response.json()["error"]["code"] == "FORBIDDEN"
    assert "audit" not in response.json()["error"]["message"].lower()

    entry = repository.audit[-1]
    assert (entry["action"], entry["outcome"]) == ("access.denied", "denied")
    assert entry["actor_role"] == "viewer"
    assert entry["rule"] == "policy.deny.role_lacks_permission"
    assert entry["policy_version"]
    assert entry["details"]["permission"] == "audit:read"


def test_case_denial_records_the_target(login, repository):
    login("analyst2").get(CASE)
    entry = repository.audit[-1]
    assert entry["target_type"] == "case"
    assert UUID(entry["target_id"]) == CASE_ID
    assert entry["rule"] == "policy.deny.no_role"


def test_bad_case_id_is_a_validation_error(login):
    response = login("analyst1").get("/api/v1/cases/1%20OR%201=1")
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "VALIDATION_FAILED"


def test_failed_audit_write_fails_the_request(login, repository):
    """An action that cannot be recorded must not go ahead."""
    client = login("viewer1")
    original = repository.append_audit

    def broken(event):
        raise RuntimeError("audit store down")

    repository.append_audit = broken
    assert client.get("/api/v1/audit/events").status_code == 500
    repository.append_audit = original
