"""Runs the real repository and API against a real PostgreSQL.

Skipped unless TEST_DATABASE_ADMIN_URL is set, for example:

    TEST_DATABASE_ADMIN_URL=postgresql://postgres:local_dev_only@127.0.0.1:5433/postgres

Each run creates a throwaway database and login, and drops them afterwards.
Connections use a role that inherits forensicvault_app, so the grants are the
same ones the API runs with in production.
"""

import json
import os
import secrets
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg import sql
from psycopg.conninfo import make_conninfo

from app.main import create_app
from app.repositories.base import (
    AuditEvent,
    ConcurrentModification,
    DuplicateRecord,
    NewVerification,
    RepositoryUnavailable,
)
from app.repositories.postgres import PostgresRepository
from security_engine.audit_chain import verify_chain
from security_engine.credentials import hash_password, hash_session_token

ADMIN_URL = os.environ.get("TEST_DATABASE_ADMIN_URL")
SCHEMA = Path(__file__).resolve().parents[2] / "db" / "schema.sql"
PASSWORD = "correct horse battery"

pytestmark = pytest.mark.skipif(not ADMIN_URL, reason="TEST_DATABASE_ADMIN_URL is not set")


@pytest.fixture(scope="module")
def database():
    """Create a throwaway database. Yields (superuser URL, app role URL)."""
    suffix = secrets.token_hex(4)
    db_name, role_name, role_password = f"fv_test_{suffix}", f"fv_test_{suffix}", secrets.token_hex(16)

    with psycopg.connect(ADMIN_URL, autocommit=True) as admin:
        admin.execute(sql.SQL("create database {}").format(sql.Identifier(db_name)))
        admin_db_url = make_conninfo(ADMIN_URL, dbname=db_name)
        with psycopg.connect(admin_db_url, autocommit=True) as connection:
            connection.execute(SCHEMA.read_text(encoding="utf-8"))
        admin.execute(
            sql.SQL("create role {} login password {} in role forensicvault_app").format(
                sql.Identifier(role_name), sql.Literal(role_password)
            )
        )

    yield admin_db_url, make_conninfo(
        ADMIN_URL, dbname=db_name, user=role_name, password=role_password
    )

    with psycopg.connect(ADMIN_URL, autocommit=True) as admin:
        admin.execute(sql.SQL("drop database {} with (force)").format(sql.Identifier(db_name)))
        admin.execute(sql.SQL("drop role {}").format(sql.Identifier(role_name)))


@pytest.fixture(scope="module")
def admin_url(database):
    return database[0]


@pytest.fixture(scope="module")
def app_url(database):
    return database[1]


@pytest.fixture(scope="module")
def repo(app_url):
    repository = PostgresRepository(app_url, max_size=10)
    repository.open()
    yield repository
    repository.close()


def _event(**overrides):
    values = {
        "occurred_at": datetime.now(UTC),
        "action": "test.event",
        "outcome": "success",
        "request_id": "r1",
        "source_ip": "192.0.2.10",
        "details": {"n": 1},
    }
    return AuditEvent(**{**values, **overrides})


def _new_user(repo, role="analyst"):
    return repo.create_user(f"u{secrets.token_hex(6)}", "x", role)


def test_app_role_really_is_limited(app_url):
    with psycopg.connect(app_url) as connection:
        assert connection.execute("select rolsuper from pg_roles where rolname = current_user").fetchone() == (False,)


def test_user_round_trip_and_duplicate(repo):
    user = _new_user(repo)
    assert repo.get_user_by_username(user.username) == user
    assert repo.get_user_by_username("no-such-user") is None
    with pytest.raises(DuplicateRecord):
        repo.create_user(user.username, "x", "viewer")


def test_injection_strings_are_just_data(repo):
    assert repo.get_user_by_username("x' or '1'='1") is None
    assert repo.get_user_by_username("x'; drop table forensicvault.users; --") is None
    repo.ping()
    assert repo.get_user_by_username("x") is None


def test_session_lifecycle(repo):
    user = _new_user(repo, "viewer")
    token_hash = hash_session_token(secrets.token_urlsafe(32))
    repo.create_session(user.id, token_hash, datetime.now(UTC) + timedelta(hours=1))

    session = repo.get_live_session(token_hash)
    assert (session.user_id, session.role) == (user.id, "viewer")

    repo.revoke_session(token_hash)
    assert repo.get_live_session(token_hash) is None


def test_expired_session_and_disabled_user_are_not_live(repo, admin_url):
    expired_user, disabled_user = _new_user(repo), _new_user(repo)
    expired, disabled = (hash_session_token(secrets.token_urlsafe(32)) for _ in range(2))
    repo.create_session(expired_user.id, expired, datetime.now(UTC) + timedelta(hours=1))
    repo.create_session(disabled_user.id, disabled, datetime.now(UTC) + timedelta(hours=1))

    with psycopg.connect(admin_url) as admin:
        admin.execute(
            """
            update forensicvault.sessions
            set created_at = now() - interval '2 hours', expires_at = now() - interval '1 hour'
            where token_hash = %s
            """,
            (expired,),
        )
        admin.execute(
            "update forensicvault.users set is_active = false where id = %s", (disabled_user.id,)
        )

    assert repo.get_live_session(expired) is None
    assert repo.get_live_session(disabled) is None


def test_case_role_lookup(repo, admin_url):
    member, stranger = _new_user(repo), _new_user(repo)
    case_id = uuid4()
    with psycopg.connect(admin_url) as admin:
        admin.execute(
            """
            insert into forensicvault.cases (id, case_number, title, created_by)
            values (%s, %s, 'Test', %s)
            """,
            (case_id, f"CASE-{secrets.token_hex(4)}", member.id),
        )
        admin.execute(
            """
            insert into forensicvault.case_members (case_id, user_id, role, added_by)
            values (%s, %s, 'analyst', %s)
            """,
            (case_id, member.id, member.id),
        )
    assert repo.get_case_role(case_id, member.id) == "analyst"
    assert repo.get_case_role(case_id, stranger.id) is None
    assert repo.get_case_role(uuid4(), member.id) is None


def test_audit_values_survive_storage_unchanged(repo):
    """Hash input must match after a database round trip, or verification would fail."""
    user = _new_user(repo)
    repo.append_audit(
        _event(
            actor_user_id=str(user.id),
            actor_role="analyst",
            source_ip="2001:db8::1",
            details={"é": "ünï", "nested": {"b": [1, True, None], "a": "x"}, "big": 2**40},
        )
    )
    repo.append_audit(_event(source_ip=None, actor_user_id=None, details={}))
    result, _ = verify_chain(repo.iter_audit_chain())
    assert result.ok, result.reason


def test_concurrent_writers_keep_the_chain_intact(repo):
    """T4: without the advisory lock, writers would fork the chain."""

    def write(worker):
        for number in range(25):
            repo.append_audit(_event(details={"worker": worker, "n": number}))

    before = sum(1 for _ in repo.iter_audit_chain())
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(write, range(8)))

    entries = list(repo.iter_audit_chain())
    assert len(entries) == before + 200
    result, checked = verify_chain(entries)
    assert result.ok, result.reason
    assert checked == len(entries)
    links = [entry["previous_hash"] for entry in entries]
    assert len(links) == len(set(links))


@pytest.mark.parametrize(
    "statement",
    [
        "update forensicvault.audit_log set action = 'x.y'",
        "delete from forensicvault.audit_log",
        "truncate forensicvault.audit_log",
        "delete from forensicvault.evidence",
        "update forensicvault.verification_results set ok = true",
        "delete from forensicvault.verification_results",
        "alter table forensicvault.audit_log disable trigger all",
        "drop table forensicvault.audit_log",
    ],
)
def test_app_role_cannot_rewrite_history(app_url, repo, statement):
    repo.append_audit(_event())
    with psycopg.connect(app_url) as connection:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            connection.execute(statement)


def test_verification_catches_tampering_by_a_superuser(repo, admin_url):
    """Run last in the chain tests: this breaks the chain for good in this database."""
    repo.append_audit(_event(action="test.victim"))
    assert verify_chain(repo.iter_audit_chain())[0].ok

    with psycopg.connect(admin_url) as admin:
        with pytest.raises(psycopg.errors.RestrictViolation):
            admin.execute(
                "update forensicvault.audit_log set outcome = 'denied' where action = 'test.victim'"
            )

    # A superuser can turn the trigger off, which is what the hash chain is for.
    with psycopg.connect(admin_url, autocommit=True) as admin:
        admin.execute("alter table forensicvault.audit_log disable trigger audit_log_no_change")
        admin.execute(
            "update forensicvault.audit_log set outcome = 'denied' where action = 'test.victim'"
        )
        admin.execute("alter table forensicvault.audit_log enable trigger audit_log_no_change")

    result, _ = verify_chain(repo.iter_audit_chain())
    assert not result.ok
    assert result.rule == "audit.entry_altered"


def test_unreachable_database_raises_the_repository_error():
    repository = PostgresRepository("postgresql://x:x@127.0.0.1:1/x?connect_timeout=1", max_size=1)
    repository.open()
    try:
        with pytest.raises(RepositoryUnavailable):
            repository.ping()
    finally:
        repository.close()


# Separate database state: the tamper test above leaves the shared chain broken.
@pytest.fixture
def api(app_url, repo, settings, admin_url):
    with psycopg.connect(admin_url, autocommit=True) as admin:
        admin.execute("alter table forensicvault.audit_log disable trigger audit_log_no_truncate")
        admin.execute("truncate forensicvault.audit_log")
        admin.execute("alter table forensicvault.audit_log enable trigger audit_log_no_truncate")
    return create_app(settings, repo)


def test_full_flow_through_the_api(api, repo, admin_url):
    admin_name = f"adm{secrets.token_hex(4)}"
    viewer_name = f"vie{secrets.token_hex(4)}"
    password_hash = hash_password(PASSWORD)
    repo.create_user(admin_name, password_hash, "admin")
    repo.create_user(viewer_name, password_hash, "viewer")

    def client():
        return TestClient(api, base_url="https://testserver", raise_server_exceptions=False)

    # Wrong password, then a real viewer hitting an admin route.
    anonymous = client()
    login = {"username": viewer_name, "password": "wrong wrong wrong"}
    assert anonymous.post("/api/v1/auth/login", json=login).status_code == 401

    viewer = client()
    response = viewer.post(
        "/api/v1/auth/login", json={"username": viewer_name, "password": PASSWORD}
    )
    assert response.status_code == 200
    viewer.headers["X-CSRF-Token"] = response.json()["csrf_token"]
    assert viewer.get("/api/v1/auth/me").json()["user"]["role"] == "viewer"
    assert viewer.get("/api/v1/audit/events").status_code == 403
    assert viewer.post("/api/v1/auth/logout").status_code == 204
    assert viewer.get("/api/v1/auth/me").status_code == 401

    # The admin sees all of it, and the chain holds.
    admin = client()
    response = admin.post(
        "/api/v1/auth/login", json={"username": admin_name, "password": PASSWORD}
    )
    assert response.status_code == 200
    events = admin.get("/api/v1/audit/events", params={"limit": 200}).json()
    trail = [(event["action"], event["outcome"], event["rule"]) for event in reversed(events)]
    assert trail == [
        ("auth.login", "failure", "auth.bad_password"),
        ("auth.login", "success", "auth.credentials_ok"),
        ("access.denied", "denied", "policy.deny.role_lacks_permission"),
        ("auth.logout", "success", None),
        ("auth.login", "success", "auth.credentials_ok"),
    ]
    assert "wrong wrong wrong" not in json.dumps(events)

    verification = admin.get("/api/v1/audit/verify").json()
    assert verification["ok"] is True, verification
    assert verification["entries_checked"] >= 5


def _sealable_evidence(repo):
    """A case with one uploading evidence item and its two analysts."""
    holder, other = _new_user(repo), _new_user(repo)
    case = repo.create_case(f"RACE-{secrets.token_hex(4)}", "Race", holder.id)
    for user in (holder, other):
        repo.add_case_member(case.id, user.id, "analyst", holder.id)
    evidence = repo.create_evidence(
        case_id=case.id,
        original_filename="race.log",
        media_type="text/plain",
        declared_size_bytes=4,
        chunk_size_bytes=4,
        total_chunks=1,
        storage_key=secrets.token_hex(16),
        current_custodian_id=holder.id,
        uploaded_by=holder.id,
    )
    repo.save_chunk(evidence.id, 0, 4, "a" * 64)
    return evidence, holder, other


def _finalize(repo, evidence, user):
    return repo.finalize_evidence(
        evidence_id=evidence.id,
        sha256="b" * 64,
        manifest_data={"file_sha256": "b" * 64},
        manifest_sha256="c" * 64,
        engine_version="test",
        user_id=user.id,
    )


def test_racing_finalizes_seal_exactly_once(repo):
    """T4 / T-final: repeated finalize produces one seal and one intake event."""
    evidence, holder, _ = _sealable_evidence(repo)

    def attempt(_):
        try:
            _finalize(repo, evidence, holder)
            return "sealed"
        except ConcurrentModification:
            return "conflict"
        except psycopg.errors.UniqueViolation:
            return "unique"

    with ThreadPoolExecutor(max_workers=6) as pool:
        outcomes = list(pool.map(attempt, range(6)))

    assert outcomes.count("sealed") == 1, outcomes
    assert len(repo.list_custody_events(evidence.id)) == 1


def test_racing_custody_transfers_leave_one_winner(repo):
    """T4: two transfers by the same holder; only the first may succeed."""
    evidence, holder, other = _sealable_evidence(repo)
    _finalize(repo, evidence, holder)
    recipients = [other] + [_new_user(repo) for _ in range(5)]

    def attempt(recipient):
        try:
            repo.append_custody_event(
                evidence_id=evidence.id,
                event_type="transfer",
                from_user_id=holder.id,
                to_user_id=recipient.id,
                reason="race",
                evidence_sha256="b" * 64,
                recorded_by=holder.id,
                expected_custodian_id=holder.id,
            )
            return recipient.id
        except ConcurrentModification:
            return None

    with ThreadPoolExecutor(max_workers=6) as pool:
        winners = [w for w in pool.map(attempt, recipients) if w]

    assert len(winners) == 1
    events = repo.list_custody_events(evidence.id)
    assert [e.sequence_no for e in events] == [1, 2]
    assert repo.get_evidence(evidence.id).current_custodian_id == winners[0]


def test_resent_chunk_keeps_the_first_hash(repo):
    evidence, _, _ = _sealable_evidence(repo)
    stored = repo.save_chunk(evidence.id, 0, 4, "f" * 64)
    assert stored.sha256 == "a" * 64


def test_policy_versions_append_and_reject_stale_writers(repo):
    admin = _new_user(repo, "admin")
    current = repo.get_policy_config()
    start = current.version if current else 0
    first = repo.append_policy_config(4096, (".pdf",), "tighten", admin.id, start)
    assert first.version == start + 1
    assert first.allowed_extensions == (".pdf",)
    assert first.changed_by_username == admin.username
    with pytest.raises(ConcurrentModification):
        repo.append_policy_config(8192, (".log",), "stale", admin.id, start)
    assert repo.get_policy_config().version == start + 1
    assert repo.list_policy_config()[0].version == start + 1


def _verification(evidence, user, ok, rule, severity):
    return NewVerification(
        evidence_id=evidence.id,
        verified_by=user.id,
        ok=ok,
        rule=rule,
        reason="test",
        severity=severity,
        confidence="certain",
        recommended_action="test action",
        recorded_sha256="b" * 64,
        calculated_sha256="b" * 64 if ok else "",
        checks=[{"ok": ok, "rule": rule, "reason": "test"}],
        chunks_checked=1,
        duration_ms=1.25,
        engine_version="test",
    )


def test_verification_history_is_kept_in_order(repo):
    evidence, holder, other = _sealable_evidence(repo)
    first = repo.record_verification(_verification(evidence, holder, True, "evidence.hash_intact", "none"))
    second = repo.record_verification(
        _verification(evidence, other, False, "evidence.chunk_missing", "critical")
    )

    history = repo.list_verifications(evidence.id)
    assert [v.id for v in history] == [second.id, first.id]
    assert history[0].verified_by_username == other.username
    assert history[0].checks == [{"ok": False, "rule": "evidence.chunk_missing", "reason": "test"}]
    assert history[1].calculated_sha256 == "b" * 64
    assert repo.list_verifications(evidence.id, limit=1) == [second]

    latest = repo.latest_verifications_for_case(evidence.case_id)
    assert latest == {evidence.id: second}


def test_verification_history_rejects_unknown_severity(repo):
    evidence, holder, _ = _sealable_evidence(repo)
    with pytest.raises(psycopg.errors.CheckViolation):
        repo.record_verification(_verification(evidence, holder, True, "x.y", "catastrophic"))
