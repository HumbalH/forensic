"""What the API needs from storage. Nothing outside repositories/ writes SQL."""

from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol
from uuid import UUID


class RepositoryUnavailable(Exception):
    """The database could not be reached. Reported to clients as a generic 503."""


class DuplicateRecord(Exception):
    """A unique constraint rejected the write."""


@dataclass(frozen=True)
class UserRecord:
    id: UUID
    username: str
    password_hash: str
    role: str
    is_active: bool


@dataclass(frozen=True)
class SessionRecord:
    """A live session and its owner. Revoked and expired sessions never produce one."""

    session_id: UUID
    user_id: UUID
    username: str
    role: str
    expires_at: datetime


@dataclass(frozen=True)
class AuditEvent:
    occurred_at: datetime
    action: str
    outcome: str
    actor_user_id: str | None = None
    actor_role: str | None = None
    target_type: str | None = None
    target_id: str | None = None
    request_id: str | None = None
    source_ip: str | None = None
    rule: str | None = None
    policy_version: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


class Repository(Protocol):
    def ping(self) -> None: ...

    def create_user(self, username: str, password_hash: str, role: str) -> UserRecord: ...

    def get_user_by_username(self, username: str) -> UserRecord | None: ...

    def record_login(self, user_id: UUID) -> None: ...

    def create_session(self, user_id: UUID, token_hash: str, expires_at: datetime) -> None: ...

    def get_live_session(self, token_hash: str) -> SessionRecord | None: ...

    def revoke_session(self, token_hash: str) -> None: ...

    def get_case_role(self, case_id: UUID, user_id: UUID) -> str | None: ...

    def append_audit(self, event: AuditEvent) -> dict[str, Any]:
        """Add an entry to the end of the hash chain. Must be safe under concurrency."""
        ...

    def list_audit(
        self, *, limit: int, before_sequence: int | None, action: str | None
    ) -> list[dict[str, Any]]: ...

    def iter_audit_chain(self) -> Iterator[dict[str, Any]]:
        """Yield every entry in sequence order, for chain verification."""
        ...
