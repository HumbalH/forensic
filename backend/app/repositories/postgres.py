"""PostgreSQL / Supabase repository. Every query is parameterized.

Tables are schema-qualified rather than relying on search_path, because Supabase
poolers can reuse a connection between clients.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool, PoolTimeout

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
from security_engine.canonical import canonical_json
from security_engine.custody import compute_custody_event_hash
from security_engine.hashing import sha256_bytes
from security_engine.notes import compute_note_seal_hash

# Arbitrary fixed keys for advisory locks to prevent concurrent sequence conflicts.
_AUDIT_CHAIN_LOCK = 7_204_113
_CUSTODY_CHAIN_LOCK = 7_204_114
_NOTES_CHAIN_LOCK = 7_204_115
_POLICY_CONFIG_LOCK = 7_204_116

_AUDIT_COLUMNS = """
    sequence_no, occurred_at, actor_user_id, actor_role, action, outcome, target_type,
    target_id, request_id, source_ip, rule, policy_version, details, previous_hash, entry_hash
"""


def _clean_audit_row(row: dict[str, Any]) -> dict[str, Any]:
    """Turn driver types back into the plain values the entry was hashed with."""
    row["actor_user_id"] = str(row["actor_user_id"]) if row["actor_user_id"] else None
    row["source_ip"] = str(row["source_ip"]) if row["source_ip"] else None
    return row


class PostgresRepository:
    def __init__(self, database_url: str, *, min_size: int = 1, max_size: int = 10) -> None:
        self._pool = ConnectionPool(
            database_url,
            min_size=min_size,
            max_size=max_size,
            open=False,
            timeout=5,
            kwargs={"row_factory": dict_row, "prepare_threshold": None},
        )

    def open(self) -> None:
        self._pool.open(wait=False)

    def close(self) -> None:
        self._pool.close()

    @contextmanager
    def _connection(self) -> Iterator[psycopg.Connection]:
        try:
            with self._pool.connection() as connection:
                yield connection
        except (PoolTimeout, psycopg.OperationalError) as error:
            raise RepositoryUnavailable from error

    def ping(self) -> None:
        with self._connection() as connection:
            connection.execute("select 1")

    # ---------------------------------------------------------------------------
    # Users & Sessions
    # ---------------------------------------------------------------------------

    def create_user(self, username: str, password_hash: str, role: str) -> UserRecord:
        try:
            with self._connection() as connection:
                row = connection.execute(
                    """
                    insert into forensicvault.users (username, password_hash, role)
                    values (%s, %s, %s)
                    returning id, username, password_hash, role, is_active
                    """,
                    (username, password_hash, role),
                ).fetchone()
        except psycopg.errors.UniqueViolation as error:
            raise DuplicateRecord from error
        return UserRecord(**row)

    def list_users(self) -> list[UserRecord]:
        with self._connection() as connection:
            rows = connection.execute(
                """
                select id, username, password_hash, role, is_active
                from forensicvault.users
                where is_active = true
                order by username asc
                """
            ).fetchall()
        return [UserRecord(**row) for row in rows]

    def get_user_by_username(self, username: str) -> UserRecord | None:
        with self._connection() as connection:
            row = connection.execute(
                """
                select id, username, password_hash, role, is_active
                from forensicvault.users
                where username = %s
                """,
                (username,),
            ).fetchone()
        return UserRecord(**row) if row else None

    def get_user_by_id(self, user_id: UUID) -> UserRecord | None:
        with self._connection() as connection:
            row = connection.execute(
                """
                select id, username, password_hash, role, is_active
                from forensicvault.users
                where id = %s
                """,
                (user_id,),
            ).fetchone()
        return UserRecord(**row) if row else None

    def record_login(self, user_id: UUID) -> None:
        with self._connection() as connection:
            connection.execute(
                "update forensicvault.users set last_login_at = now() where id = %s",
                (user_id,),
            )

    def create_session(self, user_id: UUID, token_hash: str, expires_at: datetime) -> None:
        with self._connection() as connection:
            connection.execute(
                """
                insert into forensicvault.sessions (user_id, token_hash, expires_at)
                values (%s, %s, %s)
                """,
                (user_id, token_hash, expires_at),
            )

    def get_live_session(self, token_hash: str) -> SessionRecord | None:
        with self._connection() as connection:
            row = connection.execute(
                """
                select s.id as session_id, s.user_id, u.username, u.role, s.expires_at
                from forensicvault.sessions s
                join forensicvault.users u on u.id = s.user_id
                where s.token_hash = %s
                  and s.revoked_at is null
                  and s.expires_at > now()
                  and u.is_active
                """,
                (token_hash,),
            ).fetchone()
        return SessionRecord(**row) if row else None

    def revoke_session(self, token_hash: str) -> None:
        with self._connection() as connection:
            connection.execute(
                """
                update forensicvault.sessions
                set revoked_at = now()
                where token_hash = %s and revoked_at is null
                """,
                (token_hash,),
            )

    # ---------------------------------------------------------------------------
    # Cases & Members
    # ---------------------------------------------------------------------------

    def create_case(self, case_number: str, title: str, created_by: UUID) -> CaseRecord:
        try:
            with self._connection() as connection:
                row = connection.execute(
                    """
                    insert into forensicvault.cases (case_number, title, created_by)
                    values (%s, %s, %s)
                    returning id, case_number, title, status, created_by, created_at
                    """,
                    (case_number, title, created_by),
                ).fetchone()
        except psycopg.errors.UniqueViolation as error:
            raise DuplicateRecord from error
        return CaseRecord(**row)

    def get_case(self, case_id: UUID) -> CaseRecord | None:
        with self._connection() as connection:
            row = connection.execute(
                """
                select id, case_number, title, status, created_by, created_at
                from forensicvault.cases
                where id = %s
                """,
                (case_id,),
            ).fetchone()
        return CaseRecord(**row) if row else None

    def list_cases_for_user(self, user_id: UUID, role: str) -> list[CaseRecord]:
        with self._connection() as connection:
            if role == "admin":
                rows = connection.execute(
                    """
                    select id, case_number, title, status, created_by, created_at
                    from forensicvault.cases
                    order by created_at desc
                    """
                ).fetchall()
            else:
                rows = connection.execute(
                    """
                    select c.id, c.case_number, c.title, c.status, c.created_by, c.created_at
                    from forensicvault.cases c
                    join forensicvault.case_members cm on cm.case_id = c.id
                    where cm.user_id = %s
                    order by c.created_at desc
                    """,
                    (user_id,),
                ).fetchall()
        return [CaseRecord(**row) for row in rows]

    def add_case_member(self, case_id: UUID, user_id: UUID, role: str, added_by: UUID) -> None:
        try:
            with self._connection() as connection:
                connection.execute(
                    """
                    insert into forensicvault.case_members (case_id, user_id, role, added_by)
                    values (%s, %s, %s, %s)
                    on conflict (case_id, user_id) do update set role = excluded.role
                    """,
                    (case_id, user_id, role, added_by),
                )
        except psycopg.errors.UniqueViolation as error:
            raise DuplicateRecord from error

    def list_case_members(self, case_id: UUID) -> list[CaseMemberRecord]:
        with self._connection() as connection:
            rows = connection.execute(
                """
                select cm.case_id, cm.user_id, cm.role, u.username
                from forensicvault.case_members cm
                join forensicvault.users u on u.id = cm.user_id
                where cm.case_id = %s
                order by u.username asc
                """,
                (case_id,),
            ).fetchall()
        return [CaseMemberRecord(**row) for row in rows]

    def get_case_role(self, case_id: UUID, user_id: UUID) -> str | None:
        with self._connection() as connection:
            row = connection.execute(
                """
                select role
                from forensicvault.case_members
                where case_id = %s and user_id = %s
                """,
                (case_id, user_id),
            ).fetchone()
        return row["role"] if row else None

    # ---------------------------------------------------------------------------
    # Evidence & Chunks (FR-2 & FR-3)
    # ---------------------------------------------------------------------------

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
        with self._connection() as connection:
            row = connection.execute(
                """
                insert into forensicvault.evidence (
                    case_id, original_filename, media_type, declared_size_bytes,
                    chunk_size_bytes, total_chunks, storage_key, current_custodian_id, uploaded_by
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                returning id, case_id, original_filename, media_type, declared_size_bytes,
                          chunk_size_bytes, total_chunks, status, sha256, storage_key,
                          current_custodian_id, uploaded_by, created_at, sealed_at,
                          rejection_rule, rejection_reason
                """,
                (
                    case_id,
                    original_filename,
                    media_type,
                    declared_size_bytes,
                    chunk_size_bytes,
                    total_chunks,
                    storage_key,
                    current_custodian_id,
                    uploaded_by,
                ),
            ).fetchone()
        return EvidenceRecord(**row)

    def get_evidence(self, evidence_id: UUID) -> EvidenceRecord | None:
        with self._connection() as connection:
            row = connection.execute(
                """
                select id, case_id, original_filename, media_type, declared_size_bytes,
                       chunk_size_bytes, total_chunks, status, sha256, storage_key,
                       current_custodian_id, uploaded_by, created_at, sealed_at,
                       rejection_rule, rejection_reason
                from forensicvault.evidence
                where id = %s
                """,
                (evidence_id,),
            ).fetchone()
        return EvidenceRecord(**row) if row else None

    def list_evidence_for_case(self, case_id: UUID) -> list[EvidenceRecord]:
        with self._connection() as connection:
            rows = connection.execute(
                """
                select id, case_id, original_filename, media_type, declared_size_bytes,
                       chunk_size_bytes, total_chunks, status, sha256, storage_key,
                       current_custodian_id, uploaded_by, created_at, sealed_at,
                       rejection_rule, rejection_reason
                from forensicvault.evidence
                where case_id = %s
                order by created_at desc
                """,
                (case_id,),
            ).fetchall()
        return [EvidenceRecord(**row) for row in rows]

    def save_chunk(
        self, evidence_id: UUID, chunk_index: int, size_bytes: int, sha256: str
    ) -> ChunkRecord:
        with self._connection() as connection:
            row = connection.execute(
                """
                insert into forensicvault.evidence_chunks (evidence_id, chunk_index, size_bytes, sha256)
                values (%s, %s, %s, %s)
                on conflict (evidence_id, chunk_index) do nothing
                returning evidence_id, chunk_index, size_bytes, sha256
                """,
                (evidence_id, chunk_index, size_bytes, sha256),
            ).fetchone()
            if row is None:
                row = connection.execute(
                    """
                    select evidence_id, chunk_index, size_bytes, sha256
                    from forensicvault.evidence_chunks
                    where evidence_id = %s and chunk_index = %s
                    """,
                    (evidence_id, chunk_index),
                ).fetchone()
        return ChunkRecord(**row)

    def get_chunk(self, evidence_id: UUID, chunk_index: int) -> ChunkRecord | None:
        with self._connection() as connection:
            row = connection.execute(
                """
                select evidence_id, chunk_index, size_bytes, sha256
                from forensicvault.evidence_chunks
                where evidence_id = %s and chunk_index = %s
                """,
                (evidence_id, chunk_index),
            ).fetchone()
        return ChunkRecord(**row) if row else None

    def list_chunks(self, evidence_id: UUID) -> list[ChunkRecord]:
        with self._connection() as connection:
            rows = connection.execute(
                """
                select evidence_id, chunk_index, size_bytes, sha256
                from forensicvault.evidence_chunks
                where evidence_id = %s
                order by chunk_index asc
                """,
                (evidence_id,),
            ).fetchall()
        return [ChunkRecord(**row) for row in rows]

    def finalize_evidence(
        self,
        evidence_id: UUID,
        sha256: str,
        manifest_data: dict[str, Any],
        manifest_sha256: str,
        engine_version: str,
        user_id: UUID,
    ) -> CustodyRecord:
        with self._connection() as connection:
            with connection.transaction():
                sealed = connection.execute(
                    """
                    update forensicvault.evidence
                    set status = 'sealed', sha256 = %s, sealed_at = now()
                    where id = %s and status = 'uploading'
                    returning id
                    """,
                    (sha256, evidence_id),
                ).fetchone()
                if sealed is None:
                    # Another finalize won, or the upload was rejected meanwhile.
                    raise ConcurrentModification
                connection.execute(
                    """
                    insert into forensicvault.evidence_manifests (
                        evidence_id, algorithm, file_sha256, manifest, manifest_sha256, engine_version, created_by
                    )
                    values (%s, 'sha256', %s, %s, %s, %s, %s)
                    """,
                    (
                        evidence_id,
                        sha256,
                        Jsonb(manifest_data),
                        manifest_sha256,
                        engine_version,
                        user_id,
                    ),
                )
                return self._append_custody(
                    connection,
                    evidence_id=evidence_id,
                    event_type="intake",
                    from_user_id=None,
                    to_user_id=user_id,
                    reason="Initial evidence intake and SHA-256 sealing",
                    evidence_sha256=sha256,
                    recorded_by=user_id,
                )

    def get_manifest(self, evidence_id: UUID) -> dict[str, Any] | None:
        with self._connection() as connection:
            row = connection.execute(
                """
                select file_sha256, manifest, manifest_sha256, engine_version, created_at
                from forensicvault.evidence_manifests
                where evidence_id = %s
                """,
                (evidence_id,),
            ).fetchone()
        return dict(row) if row else None

    def reject_evidence(self, evidence_id: UUID, rule: str, reason: str) -> None:
        with self._connection() as connection:
            connection.execute(
                """
                update forensicvault.evidence
                set status = 'rejected', rejection_rule = %s, rejection_reason = %s
                where id = %s and status = 'uploading'
                """,
                (rule, reason, evidence_id),
            )

    # ---------------------------------------------------------------------------
    # Verification history
    # ---------------------------------------------------------------------------

    _VERIFICATION_SELECT = """
        select v.id, v.evidence_id, v.verified_by, u.username as verified_by_username,
               v.verified_at, v.ok, v.rule, v.reason, v.severity, v.confidence,
               v.recommended_action, v.recorded_sha256, v.calculated_sha256, v.checks,
               v.chunks_checked, v.duration_ms, v.engine_version
        from forensicvault.verification_results v
        join forensicvault.users u on u.id = v.verified_by
    """

    def record_verification(self, result: NewVerification) -> VerificationRecord:
        with self._connection() as connection:
            row = connection.execute(
                """
                insert into forensicvault.verification_results (
                    evidence_id, verified_by, ok, rule, reason, severity, confidence,
                    recommended_action, recorded_sha256, calculated_sha256, checks,
                    chunks_checked, duration_ms, engine_version
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                returning id
                """,
                (
                    result.evidence_id,
                    result.verified_by,
                    result.ok,
                    result.rule,
                    result.reason,
                    result.severity,
                    result.confidence,
                    result.recommended_action,
                    result.recorded_sha256,
                    result.calculated_sha256,
                    Jsonb(result.checks),
                    result.chunks_checked,
                    result.duration_ms,
                    result.engine_version,
                ),
            ).fetchone()
            saved = connection.execute(
                self._VERIFICATION_SELECT + " where v.id = %s", (row["id"],)
            ).fetchone()
        return VerificationRecord(**saved)

    def list_verifications(self, evidence_id: UUID, limit: int = 50) -> list[VerificationRecord]:
        with self._connection() as connection:
            rows = connection.execute(
                self._VERIFICATION_SELECT
                + " where v.evidence_id = %s order by v.verified_at desc, v.id desc limit %s",
                (evidence_id, limit),
            ).fetchall()
        return [VerificationRecord(**row) for row in rows]

    def latest_verifications_for_case(self, case_id: UUID) -> dict[UUID, VerificationRecord]:
        with self._connection() as connection:
            rows = connection.execute(
                """
                select distinct on (v.evidence_id)
                       v.id, v.evidence_id, v.verified_by, u.username as verified_by_username,
                       v.verified_at, v.ok, v.rule, v.reason, v.severity, v.confidence,
                       v.recommended_action, v.recorded_sha256, v.calculated_sha256, v.checks,
                       v.chunks_checked, v.duration_ms, v.engine_version
                from forensicvault.verification_results v
                join forensicvault.users u on u.id = v.verified_by
                join forensicvault.evidence e on e.id = v.evidence_id
                where e.case_id = %s
                order by v.evidence_id, v.verified_at desc, v.id desc
                """,
                (case_id,),
            ).fetchall()
        return {row["evidence_id"]: VerificationRecord(**row) for row in rows}

    # ---------------------------------------------------------------------------
    # Custody Events (FR-4)
    # ---------------------------------------------------------------------------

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
        with self._connection() as connection:
            with connection.transaction():
                # The row lock serialises transfers of the same item, so the holder
                # checked here is still the holder when the event is written.
                holder = connection.execute(
                    """
                    select current_custodian_id from forensicvault.evidence
                    where id = %s for update
                    """,
                    (evidence_id,),
                ).fetchone()
                if holder is None or holder["current_custodian_id"] != expected_custodian_id:
                    raise ConcurrentModification
                return self._append_custody(
                    connection,
                    evidence_id=evidence_id,
                    event_type=event_type,
                    from_user_id=from_user_id,
                    to_user_id=to_user_id,
                    reason=reason,
                    evidence_sha256=evidence_sha256,
                    recorded_by=recorded_by,
                )

    def _append_custody(
        self,
        connection: psycopg.Connection,
        *,
        evidence_id: UUID,
        event_type: str,
        from_user_id: UUID | None,
        to_user_id: UUID,
        reason: str,
        evidence_sha256: str,
        recorded_by: UUID,
    ) -> CustodyRecord:
        """Write the next link of the item's custody chain. Caller holds a transaction."""
        connection.execute("select pg_advisory_xact_lock(%s)", (_CUSTODY_CHAIN_LOCK,))
        tail = connection.execute(
            """
            select sequence_no, event_hash
            from forensicvault.custody_events
            where evidence_id = %s
            order by sequence_no desc
            limit 1
            """,
            (evidence_id,),
        ).fetchone()

        sequence_no = (tail["sequence_no"] + 1) if tail else 1
        previous_hash = tail["event_hash"] if tail else None
        occurred_at = datetime.now(UTC)

        event_dict = {
            "sequence_no": sequence_no,
            "evidence_id": evidence_id,
            "event_type": event_type,
            "from_user_id": from_user_id,
            "to_user_id": to_user_id,
            "reason": reason,
            "evidence_sha256": evidence_sha256,
            "occurred_at": occurred_at,
        }
        event_hash = compute_custody_event_hash(event_dict, previous_hash)

        row = connection.execute(
            """
            insert into forensicvault.custody_events (
                evidence_id, sequence_no, event_type, from_user_id, to_user_id,
                reason, evidence_sha256, previous_hash, event_hash, recorded_by, occurred_at
            )
            values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            returning id, evidence_id, sequence_no, event_type, from_user_id, to_user_id,
                      reason, evidence_sha256, previous_hash, event_hash, recorded_by, occurred_at
            """,
            (
                evidence_id,
                sequence_no,
                event_type,
                from_user_id,
                to_user_id,
                reason,
                evidence_sha256,
                previous_hash,
                event_hash,
                recorded_by,
                occurred_at,
            ),
        ).fetchone()

        if event_type != "intake":
            connection.execute(
                "update forensicvault.evidence set current_custodian_id = %s where id = %s",
                (to_user_id, evidence_id),
            )
        return CustodyRecord(**row)

    def list_custody_events(self, evidence_id: UUID) -> list[CustodyRecord]:
        with self._connection() as connection:
            rows = connection.execute(
                """
                select id, evidence_id, sequence_no, event_type, from_user_id, to_user_id,
                       reason, evidence_sha256, previous_hash, event_hash, recorded_by, occurred_at
                from forensicvault.custody_events
                where evidence_id = %s
                order by sequence_no asc
                """,
                (evidence_id,),
            ).fetchall()
        return [CustodyRecord(**row) for row in rows]

    # ---------------------------------------------------------------------------
    # Sealed Notes (FR-5)
    # ---------------------------------------------------------------------------

    def append_sealed_note(
        self, evidence_id: UUID, author_id: UUID, content: str
    ) -> SealedNoteRecord:
        with self._connection() as connection:
            with connection.transaction():
                connection.execute("select pg_advisory_xact_lock(%s)", (_NOTES_CHAIN_LOCK,))
                tail = connection.execute(
                    """
                    select sequence_no, seal_hash
                    from forensicvault.sealed_notes
                    where evidence_id = %s
                    order by sequence_no desc
                    limit 1
                    """,
                    (evidence_id,),
                ).fetchone()

                sequence_no = (tail["sequence_no"] + 1) if tail else 1
                previous_hash = tail["seal_hash"] if tail else None
                created_at = datetime.now(UTC)
                note_sha256 = sha256_bytes(content.encode("utf-8"))

                note_dict = {
                    "evidence_id": evidence_id,
                    "sequence_no": sequence_no,
                    "author_id": author_id,
                    "content": content,
                    "note_sha256": note_sha256,
                    "created_at": created_at,
                }
                seal_hash = compute_note_seal_hash(note_dict, previous_hash)

                row = connection.execute(
                    """
                    insert into forensicvault.sealed_notes (
                        evidence_id, sequence_no, author_id, content, note_sha256,
                        previous_hash, seal_hash, created_at
                    )
                    values (%s, %s, %s, %s, %s, %s, %s, %s)
                    returning id, evidence_id, sequence_no, author_id, content,
                              note_sha256, previous_hash, seal_hash, created_at
                    """,
                    (
                        evidence_id,
                        sequence_no,
                        author_id,
                        content,
                        note_sha256,
                        previous_hash,
                        seal_hash,
                        created_at,
                    ),
                ).fetchone()

                author = connection.execute(
                    "select username from forensicvault.users where id = %s", (author_id,)
                ).fetchone()
                username = author["username"] if author else "unknown"

        return SealedNoteRecord(author_username=username, **row)

    def list_sealed_notes(self, evidence_id: UUID) -> list[SealedNoteRecord]:
        with self._connection() as connection:
            rows = connection.execute(
                """
                select n.id, n.evidence_id, n.sequence_no, n.author_id, u.username as author_username,
                       n.content, n.note_sha256, n.previous_hash, n.seal_hash, n.created_at
                from forensicvault.sealed_notes n
                join forensicvault.users u on u.id = n.author_id
                where n.evidence_id = %s
                order by n.sequence_no asc
                """,
                (evidence_id,),
            ).fetchall()
        return [SealedNoteRecord(**row) for row in rows]

    # ---------------------------------------------------------------------------
    # Admin policy configuration
    # ---------------------------------------------------------------------------

    _POLICY_SELECT = """
        select p.version, p.max_upload_bytes, p.allowed_extensions, p.reason,
               p.changed_by, u.username as changed_by_username, p.changed_at
        from forensicvault.policy_config p
        left join forensicvault.users u on u.id = p.changed_by
    """

    @staticmethod
    def _policy_record(row: dict[str, Any]) -> PolicyConfigRecord:
        return PolicyConfigRecord(**{**row, "allowed_extensions": tuple(row["allowed_extensions"])})

    def get_policy_config(self) -> PolicyConfigRecord | None:
        with self._connection() as connection:
            row = connection.execute(
                self._POLICY_SELECT + " order by p.version desc limit 1"
            ).fetchone()
        return self._policy_record(row) if row else None

    def list_policy_config(self) -> list[PolicyConfigRecord]:
        with self._connection() as connection:
            rows = connection.execute(
                self._POLICY_SELECT + " order by p.version desc limit 50"
            ).fetchall()
        return [self._policy_record(row) for row in rows]

    def append_policy_config(
        self,
        max_upload_bytes: int,
        allowed_extensions: tuple[str, ...],
        reason: str,
        changed_by: UUID,
        expected_version: int,
    ) -> PolicyConfigRecord:
        try:
            with self._connection() as connection:
                with connection.transaction():
                    connection.execute(
                        "select pg_advisory_xact_lock(%s)", (_POLICY_CONFIG_LOCK,)
                    )
                    current = connection.execute(
                        "select coalesce(max(version), 0) as v from forensicvault.policy_config"
                    ).fetchone()["v"]
                    if current != expected_version:
                        raise ConcurrentModification
                    connection.execute(
                        """
                        insert into forensicvault.policy_config
                            (version, max_upload_bytes, allowed_extensions, reason, changed_by)
                        values (%s, %s, %s, %s, %s)
                        """,
                        (current + 1, max_upload_bytes, list(allowed_extensions), reason, changed_by),
                    )
                    row = connection.execute(
                        self._POLICY_SELECT + " where p.version = %s", (current + 1,)
                    ).fetchone()
        except psycopg.errors.UniqueViolation as error:
            raise ConcurrentModification from error
        return self._policy_record(row)

    # ---------------------------------------------------------------------------
    # Audit Log (FR-6)
    # ---------------------------------------------------------------------------

    def append_audit(self, event: AuditEvent) -> dict[str, Any]:
        entry = {
            "occurred_at": event.occurred_at,
            "actor_user_id": event.actor_user_id,
            "actor_role": event.actor_role,
            "action": event.action,
            "outcome": event.outcome,
            "target_type": event.target_type,
            "target_id": event.target_id,
            "request_id": event.request_id,
            "source_ip": event.source_ip,
            "rule": event.rule,
            "policy_version": event.policy_version,
            "details": event.details,
        }
        canonical_json(event.details)

        with self._connection() as connection:
            with connection.transaction():
                connection.execute("select pg_advisory_xact_lock(%s)", (_AUDIT_CHAIN_LOCK,))
                tail = connection.execute(
                    """
                    select entry_hash
                    from forensicvault.audit_log
                    order by sequence_no desc
                    limit 1
                    """
                ).fetchone()
                previous_hash = tail["entry_hash"] if tail else None
                entry_hash = compute_entry_hash(entry, previous_hash)
                row = connection.execute(
                    f"""
                    insert into forensicvault.audit_log (
                        occurred_at, actor_user_id, actor_role, action, outcome, target_type,
                        target_id, request_id, source_ip, rule, policy_version, details,
                        previous_hash, entry_hash
                    )
                    values (
                        %(occurred_at)s, %(actor_user_id)s, %(actor_role)s, %(action)s,
                        %(outcome)s, %(target_type)s, %(target_id)s, %(request_id)s,
                        %(source_ip)s, %(rule)s, %(policy_version)s, %(details_json)s,
                        %(previous_hash)s, %(entry_hash)s
                    )
                    returning {_AUDIT_COLUMNS}
                    """,
                    {
                        **entry,
                        "details_json": Jsonb(event.details),
                        "previous_hash": previous_hash,
                        "entry_hash": entry_hash,
                    },
                ).fetchone()
        return _clean_audit_row(row)

    def list_audit(
        self, *, limit: int, before_sequence: int | None, action: str | None
    ) -> list[dict[str, Any]]:
        with self._connection() as connection:
            rows = connection.execute(
                f"""
                select {_AUDIT_COLUMNS}
                from forensicvault.audit_log
                where (%(before)s::bigint is null or sequence_no < %(before)s)
                  and (%(action)s::text is null or action = %(action)s)
                order by sequence_no desc
                limit %(limit)s
                """,
                {"before": before_sequence, "action": action, "limit": limit},
            ).fetchall()
        return [_clean_audit_row(row) for row in rows]

    def iter_audit_chain(self) -> Iterator[dict[str, Any]]:
        with self._connection() as connection:
            with connection.cursor(name="audit_chain_walk") as cursor:
                cursor.itersize = 1000
                cursor.execute(
                    f"select {_AUDIT_COLUMNS} from forensicvault.audit_log order by sequence_no"
                )
                for row in cursor:
                    yield _clean_audit_row(row)
