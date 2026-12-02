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
    CaseMemberRecord,
    CaseRecord,
    ChunkRecord,
    ConcurrentModification,
    CustodyRecord,
    DuplicateRecord,
    EvidenceRecord,
    NewVerification,
    PolicyConfigRecord,
    RepositoryUnavailable,
    SealedNoteRecord,
    SessionRecord,
    UserRecord,
    VerificationRecord,
)
from security_engine.audit_chain import compute_entry_hash
from security_engine.custody import compute_custody_event_hash
from security_engine.hashing import sha256_bytes
from security_engine.notes import compute_note_seal_hash


class InMemoryRepository:
    def __init__(self) -> None:
        self.users: dict[str, UserRecord] = {}
        self.sessions: dict[str, dict[str, Any]] = {}
        self.cases: dict[UUID, CaseRecord] = {}
        self.case_roles: dict[tuple[UUID, UUID], str] = {}
        self.evidence: dict[UUID, EvidenceRecord] = {}
        self.chunks: dict[tuple[UUID, int], ChunkRecord] = {}
        self.manifests: dict[UUID, dict[str, Any]] = {}
        self.custody: dict[UUID, list[CustodyRecord]] = {}
        self.notes: dict[UUID, list[SealedNoteRecord]] = {}
        self.audit: list[dict[str, Any]] = []
        self.policy_versions: list[PolicyConfigRecord] = []
        self.verifications: list[VerificationRecord] = []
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

    def list_users(self) -> list[UserRecord]:
        self._check_available()
        return [u for u in self.users.values() if u.is_active]

    def disable_user(self, user_id: UUID) -> None:
        for username, user in self.users.items():
            if user.id == user_id:
                self.users[username] = replace(user, is_active=False)

    def get_user_by_username(self, username: str) -> UserRecord | None:
        self._check_available()
        return self.users.get(username)

    def get_user_by_id(self, user_id: UUID) -> UserRecord | None:
        self._check_available()
        for u in self.users.values():
            if u.id == user_id:
                return u
        return None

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

    # Cases
    def create_case(self, case_number: str, title: str, created_by: UUID) -> CaseRecord:
        self._check_available()
        for c in self.cases.values():
            if c.case_number == case_number:
                raise DuplicateRecord
        case = CaseRecord(uuid4(), case_number, title, "open", created_by, datetime.now(UTC))
        self.cases[case.id] = case
        return case

    def get_case(self, case_id: UUID) -> CaseRecord | None:
        self._check_available()
        return self.cases.get(case_id)

    def list_cases_for_user(self, user_id: UUID, role: str) -> list[CaseRecord]:
        self._check_available()
        if role == "admin":
            return list(self.cases.values())
        return [
            case
            for case_id, case in self.cases.items()
            if (case_id, user_id) in self.case_roles
        ]

    def add_case_member(self, case_id: UUID, user_id: UUID, role: str, added_by: UUID) -> None:
        self._check_available()
        self.case_roles[(case_id, user_id)] = role

    def list_case_members(self, case_id: UUID) -> list[CaseMemberRecord]:
        self._check_available()
        members = []
        for (c_id, u_id), role in self.case_roles.items():
            if c_id == case_id:
                user = self.get_user_by_id(u_id)
                if user:
                    members.append(CaseMemberRecord(case_id, u_id, role, user.username))
        return members

    def get_case_role(self, case_id: UUID, user_id: UUID) -> str | None:
        self._check_available()
        return self.case_roles.get((case_id, user_id))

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
    ) -> EvidenceRecord:
        self._check_available()
        evidence = EvidenceRecord(
            id=uuid4(),
            case_id=case_id,
            original_filename=original_filename,
            media_type=media_type,
            declared_size_bytes=declared_size_bytes,
            chunk_size_bytes=chunk_size_bytes,
            total_chunks=total_chunks,
            status="uploading",
            sha256=None,
            storage_key=storage_key,
            current_custodian_id=current_custodian_id,
            uploaded_by=uploaded_by,
            created_at=datetime.now(UTC),
            sealed_at=None,
        )
        self.evidence[evidence.id] = evidence
        return evidence

    def get_evidence(self, evidence_id: UUID) -> EvidenceRecord | None:
        self._check_available()
        return self.evidence.get(evidence_id)

    def list_evidence_for_case(self, case_id: UUID) -> list[EvidenceRecord]:
        self._check_available()
        return [e for e in self.evidence.values() if e.case_id == case_id]

    def save_chunk(
        self, evidence_id: UUID, chunk_index: int, size_bytes: int, sha256: str
    ) -> ChunkRecord:
        self._check_available()
        return self.chunks.setdefault(
            (evidence_id, chunk_index), ChunkRecord(evidence_id, chunk_index, size_bytes, sha256)
        )

    def get_chunk(self, evidence_id: UUID, chunk_index: int) -> ChunkRecord | None:
        self._check_available()
        return self.chunks.get((evidence_id, chunk_index))

    def list_chunks(self, evidence_id: UUID) -> list[ChunkRecord]:
        self._check_available()
        chunks = [c for (e_id, _), c in self.chunks.items() if e_id == evidence_id]
        return sorted(chunks, key=lambda c: c.chunk_index)

    def finalize_evidence(
        self,
        evidence_id: UUID,
        sha256: str,
        manifest_data: dict[str, Any],
        manifest_sha256: str,
        engine_version: str,
        user_id: UUID,
    ) -> CustodyRecord:
        self._check_available()
        ev = self.evidence[evidence_id]
        if ev.status != "uploading":
            raise ConcurrentModification
        self.evidence[evidence_id] = replace(
            ev, status="sealed", sha256=sha256, sealed_at=datetime.now(UTC)
        )
        self.manifests[evidence_id] = {
            "algorithm": "sha256",
            "file_sha256": sha256,
            "manifest": manifest_data,
            "manifest_sha256": manifest_sha256,
            "engine_version": engine_version,
            "created_by": user_id,
        }
        return self._append_custody(
            evidence_id, "intake", None, user_id,
            "Initial evidence intake and SHA-256 sealing", sha256, user_id,
        )

    def get_manifest(self, evidence_id: UUID) -> dict[str, Any] | None:
        self._check_available()
        return self.manifests.get(evidence_id)

    def reject_evidence(self, evidence_id: UUID, rule: str, reason: str) -> None:
        self._check_available()
        ev = self.evidence[evidence_id]
        self.evidence[evidence_id] = replace(
            ev, status="rejected", rejection_rule=rule, rejection_reason=reason
        )

    # Verification history
    def record_verification(self, result: NewVerification) -> VerificationRecord:
        self._check_available()
        user = self.get_user_by_id(result.verified_by)
        record = VerificationRecord(
            id=uuid4(),
            verified_by_username=user.username if user else "unknown",
            verified_at=datetime.now(UTC),
            **asdict(result),
        )
        self.verifications.append(record)
        return record

    def list_verifications(self, evidence_id: UUID, limit: int = 50) -> list[VerificationRecord]:
        self._check_available()
        rows = [v for v in self.verifications if v.evidence_id == evidence_id]
        return list(reversed(rows))[:limit]

    def latest_verifications_for_case(self, case_id: UUID) -> dict[UUID, VerificationRecord]:
        self._check_available()
        latest: dict[UUID, VerificationRecord] = {}
        for v in self.verifications:
            ev = self.evidence.get(v.evidence_id)
            if ev is not None and ev.case_id == case_id:
                latest[v.evidence_id] = v
        return latest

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
        self._check_available()
        ev = self.evidence.get(evidence_id)
        if ev is None or ev.current_custodian_id != expected_custodian_id:
            raise ConcurrentModification
        return self._append_custody(
            evidence_id, event_type, from_user_id, to_user_id, reason, evidence_sha256, recorded_by
        )

    def _append_custody(
        self,
        evidence_id: UUID,
        event_type: str,
        from_user_id: UUID | None,
        to_user_id: UUID,
        reason: str,
        evidence_sha256: str,
        recorded_by: UUID,
    ) -> CustodyRecord:
        events = self.custody.setdefault(evidence_id, [])
        sequence_no = len(events) + 1
        previous_hash = events[-1].event_hash if events else None
        occurred_at = datetime.now(UTC)
        payload = {
            "sequence_no": sequence_no,
            "evidence_id": evidence_id,
            "event_type": event_type,
            "from_user_id": from_user_id,
            "to_user_id": to_user_id,
            "reason": reason,
            "evidence_sha256": evidence_sha256,
            "occurred_at": occurred_at,
        }
        event_hash = compute_custody_event_hash(payload, previous_hash)
        rec = CustodyRecord(
            id=uuid4(),
            evidence_id=evidence_id,
            sequence_no=sequence_no,
            event_type=event_type,
            from_user_id=from_user_id,
            to_user_id=to_user_id,
            reason=reason,
            evidence_sha256=evidence_sha256,
            previous_hash=previous_hash,
            event_hash=event_hash,
            recorded_by=recorded_by,
            occurred_at=occurred_at,
        )
        events.append(rec)
        if evidence_id in self.evidence:
            self.evidence[evidence_id] = replace(
                self.evidence[evidence_id], current_custodian_id=to_user_id
            )
        return rec

    def list_custody_events(self, evidence_id: UUID) -> list[CustodyRecord]:
        self._check_available()
        return list(self.custody.get(evidence_id, []))

    # Admin policy configuration
    def get_policy_config(self) -> PolicyConfigRecord | None:
        self._check_available()
        return self.policy_versions[-1] if self.policy_versions else None

    def list_policy_config(self) -> list[PolicyConfigRecord]:
        self._check_available()
        return list(reversed(self.policy_versions))

    def append_policy_config(
        self,
        max_upload_bytes: int,
        allowed_extensions: tuple[str, ...],
        reason: str,
        changed_by: UUID,
        expected_version: int,
    ) -> PolicyConfigRecord:
        self._check_available()
        if len(self.policy_versions) != expected_version:
            raise ConcurrentModification
        user = self.get_user_by_id(changed_by)
        record = PolicyConfigRecord(
            version=expected_version + 1,
            max_upload_bytes=max_upload_bytes,
            allowed_extensions=allowed_extensions,
            reason=reason,
            changed_by=changed_by,
            changed_by_username=user.username if user else None,
            changed_at=datetime.now(UTC),
        )
        self.policy_versions.append(record)
        return record

    # Sealed Notes
    def append_sealed_note(
        self, evidence_id: UUID, author_id: UUID, content: str
    ) -> SealedNoteRecord:
        self._check_available()
        notes = self.notes.setdefault(evidence_id, [])
        sequence_no = len(notes) + 1
        previous_hash = notes[-1].seal_hash if notes else None
        created_at = datetime.now(UTC)
        note_sha256 = sha256_bytes(content.encode("utf-8"))
        payload = {
            "evidence_id": evidence_id,
            "sequence_no": sequence_no,
            "author_id": author_id,
            "content": content,
            "note_sha256": note_sha256,
            "created_at": created_at,
        }
        seal_hash = compute_note_seal_hash(payload, previous_hash)
        user = self.get_user_by_id(author_id)
        rec = SealedNoteRecord(
            id=uuid4(),
            evidence_id=evidence_id,
            sequence_no=sequence_no,
            author_id=author_id,
            author_username=user.username if user else "unknown",
            content=content,
            note_sha256=note_sha256,
            previous_hash=previous_hash,
            seal_hash=seal_hash,
            created_at=created_at,
        )
        notes.append(rec)
        return rec

    def list_sealed_notes(self, evidence_id: UUID) -> list[SealedNoteRecord]:
        self._check_available()
        return list(self.notes.get(evidence_id, []))

    # Audit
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
        self._check_available()
        yield from self.audit
