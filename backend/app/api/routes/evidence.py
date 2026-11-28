"""Evidence intake, chunked upload, and SHA-256 manifest routes (FR-2, FR-3)."""

import hashlib
import os
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Path as FastAPIPath, Request
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.api.deps import (
    Principal,
    PrincipalDep,
    RepositoryDep,
    SettingsDep,
    require_case_permission,
)
from app.core.errors import ApiError, ErrorCode
from app.repositories.base import ChunkRecord, EvidenceRecord
from app.services import audit
from security_engine import ENGINE_VERSION
from security_engine.file_validation import UploadPolicy, validate_content, validate_metadata
from security_engine.hashing import digests_match, sha256_bytes
from security_engine.manifest import (
    ChunkRecord as ManifestChunkRecord,
    build_manifest,
    check_chunks_complete,
    verify_manifest,
)
from security_engine.policy import Permission as P

router = APIRouter(tags=["evidence"])

STORAGE_DIR = Path(__file__).resolve().parents[3] / "evidence_storage"
STORAGE_DIR.mkdir(parents=True, exist_ok=True)

ChunkIndex = Annotated[int, FastAPIPath(ge=0, le=1_000_000)]


class EvidenceCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    original_filename: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=255)]
    media_type: str
    declared_size_bytes: Annotated[int, Field(gt=0)]
    chunk_size_bytes: Annotated[int, Field(gt=0)]
    total_chunks: Annotated[int, Field(gt=0)]


class EvidenceOut(BaseModel):
    id: UUID
    case_id: UUID
    original_filename: str
    media_type: str
    declared_size_bytes: int
    chunk_size_bytes: int
    total_chunks: int
    status: str
    sha256: str | None
    current_custodian_id: UUID
    uploaded_by: UUID
    created_at: datetime
    sealed_at: datetime | None
    rejection_rule: str | None = None
    rejection_reason: str | None = None


class ChunkUploadOut(BaseModel):
    chunk_index: int
    size_bytes: int
    sha256: str


class FinalizeOut(BaseModel):
    evidence_id: UUID
    status: str
    file_sha256: str
    manifest_sha256: str
    total_chunks: int
    total_size_bytes: int


class VerificationOut(BaseModel):
    ok: bool
    rule: str
    reason: str
    recorded_sha256: str
    calculated_sha256: str
    manifest_ok: bool
    altered_chunks: list[int] = []


def _evidence_out(e: EvidenceRecord) -> EvidenceOut:
    return EvidenceOut(
        id=e.id,
        case_id=e.case_id,
        original_filename=e.original_filename,
        media_type=e.media_type,
        declared_size_bytes=e.declared_size_bytes,
        chunk_size_bytes=e.chunk_size_bytes,
        total_chunks=e.total_chunks,
        status=e.status,
        sha256=e.sha256,
        current_custodian_id=e.current_custodian_id,
        uploaded_by=e.uploaded_by,
        created_at=e.created_at,
        sealed_at=e.sealed_at,
        rejection_rule=e.rejection_rule,
        rejection_reason=e.rejection_reason,
    )


@router.get("/cases/{case_id}/evidence")
def list_evidence(
    case_id: UUID,
    principal: Annotated[Principal, Depends(require_case_permission(P.EVIDENCE_READ))],
    repository: RepositoryDep,
) -> list[EvidenceOut]:
    items = repository.list_evidence_for_case(case_id)
    return [_evidence_out(e) for e in items]


@router.post("/cases/{case_id}/evidence", status_code=201)
def start_upload(
    case_id: UUID,
    body: EvidenceCreateRequest,
    request: Request,
    principal: Annotated[Principal, Depends(require_case_permission(P.EVIDENCE_UPLOAD))],
    repository: RepositoryDep,
) -> EvidenceOut:
    policy = UploadPolicy()
    check = validate_metadata(
        body.original_filename, body.media_type, body.declared_size_bytes, policy
    )
    if not check.ok:
        audit.record(
            repository,
            request,
            action="evidence.intake_rejected",
            outcome="denied",
            actor_user_id=principal.user_id,
            actor_role=principal.role,
            target_type="case",
            target_id=str(case_id),
            rule=check.rule,
            details={"filename": body.original_filename, "media_type": body.media_type},
        )
        raise ApiError(422, ErrorCode.VALIDATION_FAILED, check.reason)

    storage_key = uuid4().hex
    target_dir = STORAGE_DIR / storage_key
    target_dir.mkdir(parents=True, exist_ok=True)

    evidence = repository.create_evidence(
        case_id=case_id,
        original_filename=body.original_filename,
        media_type=body.media_type,
        declared_size_bytes=body.declared_size_bytes,
        chunk_size_bytes=body.chunk_size_bytes,
        total_chunks=body.total_chunks,
        storage_key=storage_key,
        current_custodian_id=principal.user_id,
        uploaded_by=principal.user_id,
    )

    audit.record(
        repository,
        request,
        action="evidence.intake_start",
        outcome="success",
        actor_user_id=principal.user_id,
        actor_role=principal.role,
        target_type="evidence",
        target_id=str(evidence.id),
        details={
            "original_filename": evidence.original_filename,
            "declared_size": evidence.declared_size_bytes,
            "total_chunks": evidence.total_chunks,
        },
    )
    return _evidence_out(evidence)


@router.put("/cases/{case_id}/evidence/{evidence_id}/chunks/{chunk_index}")
async def upload_chunk(
    case_id: UUID,
    evidence_id: UUID,
    chunk_index: ChunkIndex,
    request: Request,
    principal: Annotated[Principal, Depends(require_case_permission(P.EVIDENCE_UPLOAD))],
    repository: RepositoryDep,
    settings: SettingsDep,
) -> ChunkUploadOut:
    evidence = repository.get_evidence(evidence_id)
    if not evidence or evidence.case_id != case_id:
        raise ApiError(404, ErrorCode.NOT_FOUND, "Evidence not found.")
    if evidence.status != "uploading":
        raise ApiError(400, ErrorCode.BAD_REQUEST, f"Evidence is already {evidence.status}.")
    if chunk_index >= evidence.total_chunks:
        raise ApiError(400, ErrorCode.BAD_REQUEST, "Chunk index exceeds total expected chunks.")

    data = await request.body()
    if not data:
        raise ApiError(400, ErrorCode.BAD_REQUEST, "Empty chunk data.")
    if len(data) > settings.max_chunk_body_bytes:
        raise ApiError(413, ErrorCode.PAYLOAD_TOO_LARGE, "Chunk exceeds maximum allowed size.")

    # Magic byte signature check on initial chunk
    if chunk_index == 0:
        content_check = validate_content(evidence.media_type, data[:64])
        if not content_check.ok:
            repository.reject_evidence(evidence_id, content_check.rule, content_check.reason)
            audit.record(
                repository,
                request,
                action="evidence.signature_mismatch",
                outcome="denied",
                actor_user_id=principal.user_id,
                actor_role=principal.role,
                target_type="evidence",
                target_id=str(evidence_id),
                rule=content_check.rule,
                details={"reason": content_check.reason},
            )
            raise ApiError(422, ErrorCode.VALIDATION_FAILED, content_check.reason)

    chunk_hash = sha256_bytes(data)
    chunk_dir = STORAGE_DIR / evidence.storage_key
    chunk_path = chunk_dir / f"{chunk_index}.chunk"

    # Write to a temporary file first. The database row decides which bytes own this
    # index: a retry with the same bytes is accepted, but different bytes for an index
    # already received are refused, so a chunk can't be swapped before sealing.
    temp_path = chunk_dir / f"{chunk_index}.{uuid4().hex}.part"
    temp_path.write_bytes(data)
    try:
        stored = repository.save_chunk(evidence_id, chunk_index, len(data), chunk_hash)
        if not (stored.size_bytes == len(data) and digests_match(stored.sha256, chunk_hash)):
            audit.record(
                repository,
                request,
                action="evidence.chunk_conflict",
                outcome="denied",
                actor_user_id=principal.user_id,
                actor_role=principal.role,
                target_type="evidence",
                target_id=str(evidence_id),
                rule="evidence.chunk_already_received",
                details={"chunk_index": chunk_index, "recorded_sha256": stored.sha256},
            )
            raise ApiError(
                409,
                ErrorCode.CONFLICT,
                f"Chunk {chunk_index} was already received with different content.",
            )
        os.replace(temp_path, chunk_path)
    finally:
        temp_path.unlink(missing_ok=True)

    return ChunkUploadOut(chunk_index=chunk_index, size_bytes=len(data), sha256=chunk_hash)


@router.post("/cases/{case_id}/evidence/{evidence_id}/finalize")
def finalize_upload(
    case_id: UUID,
    evidence_id: UUID,
    request: Request,
    principal: Annotated[Principal, Depends(require_case_permission(P.EVIDENCE_UPLOAD))],
    repository: RepositoryDep,
) -> FinalizeOut:
    evidence = repository.get_evidence(evidence_id)
    if not evidence or evidence.case_id != case_id:
        raise ApiError(404, ErrorCode.NOT_FOUND, "Evidence not found.")
    if evidence.status != "uploading":
        raise ApiError(400, ErrorCode.BAD_REQUEST, f"Evidence is already {evidence.status}.")

    stored_chunks = repository.list_chunks(evidence_id)
    manifest_chunks = [
        ManifestChunkRecord(index=c.chunk_index, size_bytes=c.size_bytes, sha256=c.sha256)
        for c in stored_chunks
    ]

    completeness = check_chunks_complete(manifest_chunks, evidence.total_chunks)
    if not completeness.ok:
        raise ApiError(400, ErrorCode.BAD_REQUEST, completeness.reason)

    # Stream chunks from disk to calculate full file SHA-256
    file_hasher = hashlib.sha256()
    total_bytes = 0
    chunk_dir = STORAGE_DIR / evidence.storage_key

    for c in sorted(manifest_chunks, key=lambda x: x.index):
        chunk_file = chunk_dir / f"{c.index}.chunk"
        if not chunk_file.exists():
            raise ApiError(500, ErrorCode.INTERNAL_ERROR, f"Missing chunk {c.index} on disk.")
        chunk_bytes = chunk_file.read_bytes()
        if len(chunk_bytes) != c.size_bytes or not digests_match(sha256_bytes(chunk_bytes), c.sha256):
            reason = f"Chunk {c.index} on disk does not match its recorded SHA-256."
            repository.reject_evidence(evidence_id, "evidence.chunk_mismatch", reason)
            audit.record(
                repository,
                request,
                action="evidence.seal_rejected",
                outcome="denied",
                actor_user_id=principal.user_id,
                actor_role=principal.role,
                target_type="evidence",
                target_id=str(evidence_id),
                rule="evidence.chunk_mismatch",
                details={"chunk_index": c.index},
            )
            raise ApiError(422, ErrorCode.VALIDATION_FAILED, reason)
        file_hasher.update(chunk_bytes)
        total_bytes += len(chunk_bytes)

    file_sha256 = file_hasher.hexdigest()

    # Build manifest
    manifest_data, manifest_sha256 = build_manifest(
        evidence_id=str(evidence.id),
        original_filename=evidence.original_filename,
        media_type=evidence.media_type,
        file_sha256=file_sha256,
        chunks=manifest_chunks,
    )

    repository.finalize_evidence(
        evidence_id=evidence_id,
        sha256=file_sha256,
        manifest_data=manifest_data,
        manifest_sha256=manifest_sha256,
        engine_version=ENGINE_VERSION,
        user_id=principal.user_id,
    )

    # Initial custody intake event
    repository.append_custody_event(
        evidence_id=evidence_id,
        event_type="intake",
        from_user_id=None,
        to_user_id=principal.user_id,
        reason="Initial evidence intake and SHA-256 sealing",
        evidence_sha256=file_sha256,
        recorded_by=principal.user_id,
    )

    audit.record(
        repository,
        request,
        action="evidence.sealed",
        outcome="success",
        actor_user_id=principal.user_id,
        actor_role=principal.role,
        target_type="evidence",
        target_id=str(evidence_id),
        details={
            "file_sha256": file_sha256,
            "manifest_sha256": manifest_sha256,
            "size_bytes": total_bytes,
        },
    )

    return FinalizeOut(
        evidence_id=evidence_id,
        status="sealed",
        file_sha256=file_sha256,
        manifest_sha256=manifest_sha256,
        total_chunks=len(manifest_chunks),
        total_size_bytes=total_bytes,
    )


@router.post("/cases/{case_id}/evidence/{evidence_id}/verify")
def verify_evidence(
    case_id: UUID,
    evidence_id: UUID,
    request: Request,
    principal: Annotated[Principal, Depends(require_case_permission(P.EVIDENCE_VERIFY))],
    repository: RepositoryDep,
) -> VerificationOut:
    evidence = repository.get_evidence(evidence_id)
    if not evidence or evidence.case_id != case_id:
        raise ApiError(404, ErrorCode.NOT_FOUND, "Evidence not found.")
    if evidence.status != "sealed" or not evidence.sha256:
        raise ApiError(400, ErrorCode.BAD_REQUEST, "Evidence is not sealed.")

    # Re-hash file from disk
    chunk_dir = STORAGE_DIR / evidence.storage_key
    file_hasher = hashlib.sha256()
    chunks = repository.list_chunks(evidence_id)

    altered_chunks: list[int] = []

    for c in chunks:
        chunk_file = chunk_dir / f"{c.chunk_index}.chunk"
        if not chunk_file.exists():
            return VerificationOut(
                ok=False,
                rule="evidence.chunk_missing",
                reason=f"Chunk {c.chunk_index} is missing from disk store.",
                recorded_sha256=evidence.sha256,
                calculated_sha256="",
                manifest_ok=False,
            )
        chunk_bytes = chunk_file.read_bytes()
        if not digests_match(sha256_bytes(chunk_bytes), c.sha256):
            altered_chunks.append(c.chunk_index)
        file_hasher.update(chunk_bytes)

    calculated_hash = file_hasher.hexdigest()
    matches = digests_match(calculated_hash, evidence.sha256) and not altered_chunks
    if matches:
        reason = "Evidence SHA-256 matches sealed record."
    elif altered_chunks:
        reason = (
            "Evidence content has been altered: chunk(s) "
            f"{', '.join(map(str, altered_chunks[:20]))} no longer match their recorded SHA-256."
        )
    else:
        reason = "Evidence content has been altered or tampered with."

    audit.record(
        repository,
        request,
        action="evidence.verify",
        outcome="success" if matches else "failure",
        actor_user_id=principal.user_id,
        actor_role=principal.role,
        target_type="evidence",
        target_id=str(evidence_id),
        details={
            "matches": matches,
            "calculated": calculated_hash,
            "altered_chunks": altered_chunks[:20],
        },
    )

    return VerificationOut(
        ok=matches,
        rule="evidence.hash_intact" if matches else "evidence.hash_mismatch",
        reason=reason,
        recorded_sha256=evidence.sha256,
        calculated_sha256=calculated_hash,
        manifest_ok=matches,
        altered_chunks=altered_chunks,
    )

