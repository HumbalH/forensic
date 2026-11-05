import json
from datetime import UTC, datetime, timedelta

from security_engine.credentials import hash_session_token
from tests.conftest import PASSWORD

LOGIN = "/api/v1/auth/login"
LOGOUT = "/api/v1/auth/logout"
ME = "/api/v1/auth/me"


def _credentials(username="analyst1", password=PASSWORD):
    return {"username": username, "password": password}


def test_login_success_returns_user_and_secure_cookie(client):
    response = client.post(LOGIN, json=_credentials())
    assert response.status_code == 200
    body = response.json()
    assert body["user"]["username"] == "analyst1"
    assert body["user"]["role"] == "analyst"
    assert "evidence:upload" in body["user"]["permissions"]
    assert body["csrf_token"]

    cookie = response.headers["set-cookie"].lower()
    assert "fv_session=" in cookie
    assert "httponly" in cookie and "secure" in cookie and "samesite=strict" in cookie


def test_session_token_is_not_in_the_body_and_is_stored_hashed(client, repository):
    response = client.post(LOGIN, json=_credentials())
    token = response.cookies["fv_session"]
    assert token not in response.text
    assert token not in repository.sessions
    assert hash_session_token(token) in repository.sessions


def test_username_is_case_insensitive(client):
    assert client.post(LOGIN, json=_credentials("  ANALYST1 ")).status_code == 200


def test_all_failed_logins_look_identical(client):
    responses = [
        client.post(LOGIN, json=_credentials("analyst1", "wrong password")),
        client.post(LOGIN, json=_credentials("nobody", "wrong password")),
        client.post(LOGIN, json=_credentials("gone1", PASSWORD)),
    ]
    assert {r.status_code for r in responses} == {401}
    assert {r.json()["error"]["code"] for r in responses} == {"AUTH_INVALID_CREDENTIALS"}
    assert len({r.json()["error"]["message"] for r in responses}) == 1
    assert all("set-cookie" not in r.headers for r in responses)


def test_failed_login_is_audited_without_the_secret(client, repository):
    client.post(LOGIN, json=_credentials("nobody", "MY-SECRET-PASSWORD"))
    client.post(LOGIN, json=_credentials("analyst1", "MY-SECRET-PASSWORD"))
    assert [e["rule"] for e in repository.audit] == ["auth.unknown_user", "auth.bad_password"]
    dumped = json.dumps(repository.audit, default=str)
    assert "MY-SECRET-PASSWORD" not in dumped
    assert "nobody" not in dumped


def test_login_success_is_audited(client, repository):
    client.post(LOGIN, json=_credentials())
    entry = repository.audit[-1]
    assert (entry["action"], entry["outcome"]) == ("auth.login", "success")
    assert entry["actor_role"] == "analyst"
    assert entry["request_id"]


def test_login_rate_limit_then_correct_password_still_blocked(client, repository, settings):
    for _ in range(settings.login_max_failures):
        assert client.post(LOGIN, json=_credentials(password="wrong")).status_code == 401

    blocked = client.post(LOGIN, json=_credentials())
    assert blocked.status_code == 429
    assert blocked.json()["error"]["code"] == "RATE_LIMITED"
    assert int(blocked.headers["retry-after"]) >= 1
    assert repository.audit[-1]["rule"] == "auth.rate_limited"


def test_rate_limit_is_per_username(client, settings):
    for _ in range(settings.login_max_failures):
        client.post(LOGIN, json=_credentials(password="wrong"))
    assert client.post(LOGIN, json=_credentials("viewer1")).status_code == 200


def test_successful_login_clears_failures(client, settings):
    for _ in range(settings.login_max_failures - 1):
        client.post(LOGIN, json=_credentials(password="wrong"))
    assert client.post(LOGIN, json=_credentials()).status_code == 200
    for _ in range(settings.login_max_failures - 1):
        assert client.post(LOGIN, json=_credentials(password="wrong")).status_code == 401


def test_me_requires_a_session(client):
    response = client.get(ME)
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "AUTH_REQUIRED"


def test_me_returns_user_and_same_csrf_token(login):
    client = login("viewer1")
    response = client.get(ME)
    assert response.status_code == 200
    assert response.json()["user"]["role"] == "viewer"
    assert response.json()["csrf_token"] == client.headers["X-CSRF-Token"]


def test_forged_session_cookie_is_rejected(client):
    client.cookies.set("fv_session", "forged-value")
    assert client.get(ME).status_code == 401


def test_non_ascii_session_cookie_is_rejected_cleanly(client):
    response = client.get(ME, headers={"Cookie": "fv_session=t\xf6ken".encode("latin-1")})
    assert response.status_code == 401


def test_expired_session_is_rejected(login, repository):
    client = login("analyst1")
    for session in repository.sessions.values():
        session["expires_at"] = datetime.now(UTC) - timedelta(seconds=1)
    assert client.get(ME).status_code == 401


def test_session_dies_when_the_account_is_disabled(login, repository):
    client = login("analyst1")
    repository.disable_user(repository.users["analyst1"].id)
    assert client.get(ME).status_code == 401


def test_logout_revokes_on_the_server_not_just_the_cookie(login):
    client = login("analyst1")
    token = client.cookies["fv_session"]
    assert client.post(LOGOUT).status_code == 204

    # Replaying the old cookie must not work.
    client.cookies.set("fv_session", token)
    assert client.get(ME).status_code == 401


def test_logout_needs_a_csrf_token(login, repository):
    client = login("analyst1")
    del client.headers["X-CSRF-Token"]
    response = client.post(LOGOUT)
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "CSRF_FAILED"
    assert client.get(ME).status_code == 200
    assert repository.audit[-1]["rule"] == "auth.csrf_token_invalid"


def test_csrf_token_from_another_session_is_rejected(login):
    alice = login("analyst1")
    bob = login("viewer1")
    alice.headers["X-CSRF-Token"] = bob.headers["X-CSRF-Token"]
    assert alice.post(LOGOUT).status_code == 403
