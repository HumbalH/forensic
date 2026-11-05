"""In-memory stand-in for PostgresRepository, for API tests that need no database.

tests/test_postgres.py runs the real repository against a real database.
"""

from collections.abc import Iterator
from dataclasses import asdict, replace
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from app.repositories.base import (
    AuditEvent,
    DuplicateRecord,
    RepositoryUnavailable,
    SessionRecord,
    UserRecord,
)
from security_engine.audit_chain import compute_entry_hash


class InMemoryRepository:
    def __init__(self) -> None:
        self.users: dict[str, UserRecord] = {}
        self.sessions: dict[str, dict[str, Any]] = {}
        self.case_roles: dict[tuple[UUID, UUID], str] = {}
        self.audit: list[dict[str, Any]] = []
        self.available = True

    def _check_available(self) -> None:
        if not self.available:
            raise RepositoryUnavailable

    def ping(self) -> None:
        self._check_available()

    def create_user(self, username: str, password_hash: str, role: str) -> UserRecord:
        if username in self.users:
            raise DuplicateRecord
        user = UserRecord(uuid4(), username, password_hash, role, True)
        self.users[username] = user
        return user

    def disable_user(self, user_id: UUID) -> None:
        for username, user in self.users.items():
            if user.id == user_id:
                self.users[username] = replace(user, is_active=False)

    def get_user_by_username(self, username: str) -> UserRecord | None:
        self._check_available()
        return self.users.get(username)

    def record_login(self, user_id: UUID) -> None:
        pass

    def create_session(self, user_id: UUID, token_hash: str, expires_at: datetime) -> None:
        self.sessions[token_hash] = {
            "id": uuid4(),
            "user_id": user_id,
            "expires_at": expires_at,
            "revoked": False,
        }

    def get_live_session(self, token_hash: str) -> SessionRecord | None:
        self._check_available()
        session = self.sessions.get(token_hash)
        if not session or session["revoked"] or session["expires_at"] <= datetime.now(UTC):
            return None
        user = next(u for u in self.users.values() if u.id == session["user_id"])
        if not user.is_active:
            return None
        return SessionRecord(
            session["id"], user.id, user.username, user.role, session["expires_at"]
        )

    def revoke_session(self, token_hash: str) -> None:
        self.sessions[token_hash]["revoked"] = True

    def get_case_role(self, case_id: UUID, user_id: UUID) -> str | None:
        self._check_available()
        return self.case_roles.get((case_id, user_id))

    def append_audit(self, event: AuditEvent) -> dict[str, Any]:
        self._check_available()
        previous_hash = self.audit[-1]["entry_hash"] if self.audit else None
        entry = asdict(event)
        entry["sequence_no"] = len(self.audit) + 1
        entry["previous_hash"] = previous_hash
        entry["entry_hash"] = compute_entry_hash(entry, previous_hash)
        self.audit.append(entry)
        return entry

    def list_audit(
        self, *, limit: int, before_sequence: int | None, action: str | None
    ) -> list[dict[str, Any]]:
        rows = [
            row
            for row in reversed(self.audit)
            if (before_sequence is None or row["sequence_no"] < before_sequence)
            and (action is None or row["action"] == action)
        ]
        return rows[:limit]

    def iter_audit_chain(self) -> Iterator[dict[str, Any]]:
        yield from list(self.audit)
