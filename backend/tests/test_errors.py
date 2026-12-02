import logging

import pytest
from fastapi import APIRouter
from fastapi.testclient import TestClient

from app.main import create_app
from tests.conftest import PASSWORD

SECRET_DETAIL = "password=hunter2 at /srv/app/secret.py line 42"


def _assert_envelope(response, status, code):
    assert response.status_code == status
    error = response.json()["error"]
    assert error["code"] == code
    assert error["message"]
    assert error["request_id"] == response.headers["x-request-id"]


@pytest.fixture
def crashing_client(settings, repository):
    app = create_app(settings, repository)
    router = APIRouter()

    @router.get("/crash")
    def crash():
        raise RuntimeError(SECRET_DETAIL)

    app.include_router(router)
    return TestClient(app, base_url="https://testserver", raise_server_exceptions=False)


def test_unhandled_exception_hides_all_detail(crashing_client):
    response = crashing_client.get("/crash")
    _assert_envelope(response, 500, "INTERNAL_ERROR")
    for leak in ("hunter2", "secret.py", "RuntimeError", "Traceback"):
        assert leak not in response.text
    assert response.headers["x-content-type-options"] == "nosniff"


def test_unhandled_exception_is_logged_server_side(crashing_client, caplog):
    with caplog.at_level(logging.ERROR, logger="forensicvault.errors"):
        response = crashing_client.get("/crash")
    assert response.headers["x-request-id"] in caplog.text
    assert "RuntimeError" in caplog.text


def test_database_outage_gives_a_clean_503(client, repository):
    repository.available = False
    response = client.post(
        "/api/v1/auth/login", json={"username": "analyst1", "password": PASSWORD}
    )
    _assert_envelope(response, 503, "SERVICE_UNAVAILABLE")
    assert response.headers["retry-after"] == "5"


def test_recovers_once_the_database_is_back(client, repository):
    repository.available = False
    assert client.get("/api/v1/health/ready").status_code == 503
    repository.available = True
    assert client.get("/api/v1/health/ready").status_code == 200


def test_liveness_does_not_need_the_database(client, repository):
    repository.available = False
    assert client.get("/api/v1/health").status_code == 200


def test_unknown_route_and_wrong_method_use_the_envelope(client):
    _assert_envelope(client.get("/api/v1/nope"), 404, "NOT_FOUND")
    _assert_envelope(client.get("/api/v1/auth/login"), 405, "METHOD_NOT_ALLOWED")


def test_validation_errors_never_echo_the_submitted_password(client):
    response = client.post(
        "/api/v1/auth/login",
        json={"username": "x", "password": "MY-SECRET-PASSWORD"},
    )
    _assert_envelope(response, 422, "VALIDATION_FAILED")
    assert "MY-SECRET-PASSWORD" not in response.text
    assert response.json()["error"]["fields"] == [
        {"field": "body.username", "type": "string_pattern_mismatch"}
    ]


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"username": "analyst1"},
        {"username": ["a"], "password": "x"},
        {"username": "analyst1", "password": "x" * 257},
        {"username": "analyst1", "password": "x", "is_admin": True},
    ],
)
def test_malformed_login_bodies_are_rejected(client, body):
    _assert_envelope(client.post("/api/v1/auth/login", json=body), 422, "VALIDATION_FAILED")


def test_invalid_json_is_rejected(client):
    response = client.post(
        "/api/v1/auth/login", content=b"{not json", headers={"content-type": "application/json"}
    )
    _assert_envelope(response, 422, "VALIDATION_FAILED")


def test_oversized_body_is_refused_before_parsing(client, settings):
    response = client.post(
        "/api/v1/auth/login",
        content=b"x" * (settings.max_json_body_bytes + 1),
        headers={"content-type": "application/json"},
    )
    assert response.status_code == 413
    assert response.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"
    assert response.json()["error"]["request_id"] == response.headers["x-request-id"]


def test_oversized_body_is_caught_without_a_content_length(client, settings):
    def chunks():
        for _ in range(3):
            yield b"x" * settings.max_json_body_bytes

    response = client.post(
        "/api/v1/auth/login", content=chunks(), headers={"content-type": "application/json"}
    )
    assert response.status_code == 413


def test_evidence_chunks_get_the_larger_limit(login, settings):
    client = login("analyst1")
    case = "00000000-0000-0000-0000-00000000000a"
    url = f"/api/v1/cases/{case}/evidence/{case}/chunks/0"
    # Bigger than the JSON limit, but within the chunk limit.
    fits = client.put(url, content=b"x" * (settings.max_json_body_bytes + 1))
    assert fits.status_code in {200, 404}
    too_big = client.put(url, content=b"x" * (settings.max_chunk_body_bytes + 1))
    assert too_big.status_code == 413


def test_security_headers_on_every_response(client):
    for response in (client.get("/api/v1/health"), client.get("/api/v1/nope")):
        headers = response.headers
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["x-frame-options"] == "DENY"
        assert headers["cache-control"] == "no-store"
        assert headers["strict-transport-security"].startswith("max-age=")
        assert "default-src 'none'" in headers["content-security-policy"]


def test_request_id_cannot_be_set_by_the_client(client):
    response = client.get("/api/v1/health", headers={"X-Request-ID": "forged\tvalue"})
    assert "forged" not in response.headers["x-request-id"]


def test_docs_are_off_unless_debugging(client):
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404

