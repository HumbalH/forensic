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


class ConcurrentModification(Exception):
    """The record changed between the caller's check and its write. Reported as 409."""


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
class CaseRecord:
    id: UUID
    case_number: str
    title: str
    status: str
    created_by: UUID
    created_at: datetime


@dataclass(frozen=True)
class CaseMemberRecord:
    case_id: UUID
    user_id: UUID
    role: str
    username: str


@dataclass(frozen=True)
class EvidenceRecord:
    id: UUID
    case_id: UUID
    original_filename: str
    media_type: str
    declared_size_bytes: int
    chunk_size_bytes: int
    total_chunks: int
    status: str
    sha256: str | None
    storage_key: str
    current_custodian_id: UUID
    uploaded_by: UUID
    created_at: datetime
    sealed_at: datetime | None
    rejection_rule: str | None = None
    rejection_reason: str | None = None


@dataclass(frozen=True)
class ChunkRecord:
    evidence_id: UUID
    chunk_index: int
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class CustodyRecord:
    id: UUID
    evidence_id: UUID
    sequence_no: int
    event_type: str
    from_user_id: UUID | None
    to_user_id: UUID
    reason: str
    evidence_sha256: str
    previous_hash: str | None
    event_hash: str
    recorded_by: UUID
    occurred_at: datetime


@dataclass(frozen=True)
class SealedNoteRecord:
    id: UUID
    evidence_id: UUID
    sequence_no: int
    author_id: UUID
    author_username: str
    content: str
    note_sha256: str
    previous_hash: str | None
    seal_hash: str
    created_at: datetime


@dataclass(frozen=True)
class PolicyConfigRecord:
    """One version of the admin-editable intake policy. Versions are append-only."""

    version: int
    max_upload_bytes: int
    allowed_extensions: tuple[str, ...]
    reason: str
    changed_by: UUID | None
    changed_by_username: str | None
    changed_at: datetime


@dataclass(frozen=True)
class VerificationRecord:
    """One saved verification of an evidence item. Rows are append-only."""

    id: UUID
    evidence_id: UUID
    verified_by: UUID
    verified_by_username: str
    verified_at: datetime
    ok: bool
    rule: str
    reason: str
    severity: str
    confidence: str
    recommended_action: str
    recorded_sha256: str
    calculated_sha256: str
    checks: list[dict[str, Any]]
    chunks_checked: int
    duration_ms: float
    engine_version: str


@dataclass(frozen=True)
class NewVerification:
    """What a verification produced, before it is saved."""

    evidence_id: UUID
    verified_by: UUID
    ok: bool
    rule: str
    reason: str
    severity: str
    confidence: str
    recommended_action: str
    recorded_sha256: str
    calculated_sha256: str
    checks: list[dict[str, Any]]
    chunks_checked: int
    duration_ms: float
    engine_version: str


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

    def list_users(self) -> list[UserRecord]: ...

    def get_user_by_username(self, username: str) -> UserRecord | None: ...

    def get_user_by_id(self, user_id: UUID) -> UserRecord | None: ...

    def record_login(self, user_id: UUID) -> None: ...

    def create_session(self, user_id: UUID, token_hash: str, expires_at: datetime) -> None: ...

    def get_live_session(self, token_hash: str) -> SessionRecord | None: ...

    def revoke_session(self, token_hash: str) -> None: ...

    def get_case_role(self, case_id: UUID, user_id: UUID) -> str | None: ...

    # Cases
    def create_case(self, case_number: str, title: str, created_by: UUID) -> CaseRecord: ...

    def get_case(self, case_id: UUID) -> CaseRecord | None: ...

    def list_cases_for_user(self, user_id: UUID, role: str) -> list[CaseRecord]: ...

    def add_case_member(self, case_id: UUID, user_id: UUID, role: str, added_by: UUID) -> None: ...

    def list_case_members(self, case_id: UUID) -> list[CaseMemberRecord]: ...

    # Evidence
    def create_evidence(
        self,
        case_id: UUID,
        original_filename: str,
        media_type: str,
        declared_size_bytes: int,
        chunk_size_bytes: int,
        total_chunks: int,
        storage_key: str,
        current_custodian_id: UUID,
        uploaded_by: UUID,
    ) -> EvidenceRecord: ...

    def get_evidence(self, evidence_id: UUID) -> EvidenceRecord | None: ...

    def list_evidence_for_case(self, case_id: UUID) -> list[EvidenceRecord]: ...

    def save_chunk(
        self, evidence_id: UUID, chunk_index: int, size_bytes: int, sha256: str
    ) -> ChunkRecord:
        """Insert the chunk, or return the one already stored at that index unchanged."""
        ...

    def get_chunk(self, evidence_id: UUID, chunk_index: int) -> ChunkRecord | None: ...

    def list_chunks(self, evidence_id: UUID) -> list[ChunkRecord]: ...

    def finalize_evidence(
        self,
        evidence_id: UUID,
        sha256: str,
        manifest_data: dict[str, Any],
        manifest_sha256: str,
        engine_version: str,
        user_id: UUID,
    ) -> CustodyRecord:
        """Seal the evidence, store its manifest and write the intake custody event.

        All three happen in one transaction. Raises ConcurrentModification if the
        evidence is no longer 'uploading', so a repeated finalize changes nothing.
        """
        ...

    def get_manifest(self, evidence_id: UUID) -> dict[str, Any] | None: ...

    def reject_evidence(self, evidence_id: UUID, rule: str, reason: str) -> None: ...

    # Verification history
    def record_verification(self, result: NewVerification) -> VerificationRecord: ...

    def list_verifications(self, evidence_id: UUID, limit: int = 50) -> list[VerificationRecord]:
        """Newest first."""
        ...

    def latest_verifications_for_case(self, case_id: UUID) -> dict[UUID, VerificationRecord]:
        """The most recent verification of each evidence item in the case."""
        ...

    # Custody
    def append_custody_event(
        self,
        evidence_id: UUID,
        event_type: str,
        from_user_id: UUID | None,
        to_user_id: UUID,
        reason: str,
        evidence_sha256: str,
        recorded_by: UUID,
        expected_custodian_id: UUID,
    ) -> CustodyRecord:
        """Append a custody event and move the evidence to its new holder.

        Raises ConcurrentModification if the holder is no longer
        expected_custodian_id, checked under the same lock as the write.
        """
        ...

    def list_custody_events(self, evidence_id: UUID) -> list[CustodyRecord]: ...

    # Sealed Notes
    def append_sealed_note(
        self, evidence_id: UUID, author_id: UUID, content: str
    ) -> SealedNoteRecord: ...

    def list_sealed_notes(self, evidence_id: UUID) -> list[SealedNoteRecord]: ...

    # Admin policy configuration
    def get_policy_config(self) -> PolicyConfigRecord | None:
        """The newest version, or None if the admin has never changed the defaults."""
        ...

    def list_policy_config(self) -> list[PolicyConfigRecord]: ...

    def append_policy_config(
        self,
        max_upload_bytes: int,
        allowed_extensions: tuple[str, ...],
        reason: str,
        changed_by: UUID,
        expected_version: int,
    ) -> PolicyConfigRecord:
        """Add a new version. Raises ConcurrentModification if expected_version is stale."""
        ...

    # Audit
    def append_audit(self, event: AuditEvent) -> dict[str, Any]:
        """Add an entry to the end of the hash chain. Must be safe under concurrency."""
        ...

    def list_audit(
        self, *, limit: int, before_sequence: int | None, action: str | None
    ) -> list[dict[str, Any]]: ...

    def iter_audit_chain(self) -> Iterator[dict[str, Any]]:
        """Yield every entry in sequence order, for chain verification."""
        ...
