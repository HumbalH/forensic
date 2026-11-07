from uuid import UUID

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app
from security_engine.credentials import hash_password
from tests.fakes import InMemoryRepository

PASSWORD = "correct horse battery"
CASE_ID = UUID("00000000-0000-0000-0000-00000000000a")
OTHER_CASE_ID = UUID("00000000-0000-0000-0000-00000000000b")
# Hashing is deliberately slow, so share one hash across the test users.
_PASSWORD_HASH = hash_password(PASSWORD)


@pytest.fixture
def settings() -> Settings:
    return Settings(
        _env_file=None,
        database_url="postgresql://unused",
        csrf_secret="t" * 40,
        cookie_secure=True,
    )


@pytest.fixture
def repository() -> InMemoryRepository:
    repo = InMemoryRepository()
    repo.create_user("admin1", _PASSWORD_HASH, "admin")
    analyst = repo.create_user("analyst1", _PASSWORD_HASH, "analyst")
    viewer = repo.create_user("viewer1", _PASSWORD_HASH, "viewer")
    repo.create_user("analyst2", _PASSWORD_HASH, "analyst")  # member of no case
    disabled = repo.create_user("gone1", _PASSWORD_HASH, "analyst")
    repo.disable_user(disabled.id)
    repo.case_roles[(CASE_ID, analyst.id)] = "analyst"
    repo.case_roles[(CASE_ID, viewer.id)] = "viewer"
    from datetime import UTC, datetime
    from app.repositories.base import CaseRecord, EvidenceRecord
    repo.cases[CASE_ID] = CaseRecord(
        id=CASE_ID,
        case_number="CASE-001",
        title="Test Case",
        status="open",
        created_by=analyst.id,
        created_at=datetime.now(UTC),
    )
    repo.evidence[UUID("00000000-0000-0000-0000-000000000000")] = EvidenceRecord(
        id=UUID("00000000-0000-0000-0000-000000000000"),
        case_id=CASE_ID,
        original_filename="evidence.pcap",
        media_type="application/vnd.tcpdump.pcap",
        declared_size_bytes=1000,
        chunk_size_bytes=1000,
        total_chunks=1,
        status="sealed",
        sha256="0" * 64,
        storage_key="test_storage",
        current_custodian_id=analyst.id,
        uploaded_by=analyst.id,
        created_at=datetime.now(UTC),
        sealed_at=datetime.now(UTC),
    )
    return repo


@pytest.fixture
def app(settings, repository):
    return create_app(settings, repository)


@pytest.fixture
def client(app):
    # https, because the session cookie is Secure. raise_server_exceptions=False so
    # tests see the response a real client would get from a 500.
    return TestClient(app, base_url="https://testserver", raise_server_exceptions=False)


@pytest.fixture
def login(app):
    """Return a signed-in client whose CSRF header is already set."""

    def _login(username: str, password: str = PASSWORD) -> TestClient:
        client = TestClient(app, base_url="https://testserver", raise_server_exceptions=False)
        response = client.post(
            "/api/v1/auth/login", json={"username": username, "password": password}
        )
        assert response.status_code == 200, response.text
        client.headers["X-CSRF-Token"] = response.json()["csrf_token"]
        return client

    return _login
