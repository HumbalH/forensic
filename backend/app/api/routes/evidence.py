"""Evidence intake, chunked upload, and SHA-256 manifest routes (FR-2, FR-3)."""

import hashlib
import os
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Path as FastAPIPath, Query, Request
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.api.deps import (
    Principal,
    PrincipalDep,
    RepositoryDep,
    SettingsDep,
    require_case_permission,
)
from app.core.errors import ApiError, ErrorCode, conflict
from app.repositories.base import (
    ChunkRecord,
    ConcurrentModification,
    EvidenceRecord,
    NewVerification,
    VerificationRecord,
)
from app.services import audit
from security_engine import ENGINE_VERSION
from security_engine.assessment import assess, assess_evidence
from security_engine.file_validation import (
    UploadPolicy,
    validate_chunk_layout,
    validate_content,
    validate_metadata,
)
from security_engine.hashing import digests_match, sha256_bytes
from security_engine.manifest import (
    ChunkRecord as ManifestChunkRecord,
    build_manifest,
    check_chunks_complete,
    verify_chunks,
    verify_manifest,
)
from security_engine.results import CheckResult
from security_engine.policy import Permission as P

router = APIRouter(tags=["evidence"])

STORAGE_DIR = Path(__file__).resolve().parents[3] / "evidence_storage"
STORAGE_DIR.mkdir(parents=True, exist_ok=True)

ChunkIndex = Annotated[int, FastAPIPath(ge=0, le=1_000_000)]


class EvidenceCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    original_filename: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=255)]
    # A MIME type such as image/png. The policy then requires the exact type for the extension.
    media_type: Annotated[
        str, StringConstraints(max_length=100, pattern=r"^[a-z0-9.+-]+/[a-z0-9.+-]+$")
    ]
    declared_size_bytes: Annotated[int, Field(gt=0)]
    chunk_size_bytes: Annotated[int, Field(gt=0)]
    total_chunks: Annotated[int, Field(gt=0)]


class AssessmentOut(BaseModel):
    """How serious a result is and what to do about it, from security_engine/assessment.py."""

    rule: str
    severity: str
    confidence: str
    recommended_action: str
    # "verification" when the latest verify decided it, otherwise "status".
    basis: str


class VerificationSummary(BaseModel):
    id: UUID
    ok: bool
    rule: str
    severity: str
    verified_at: datetime
    verified_by_username: str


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
    assessment: AssessmentOut | None = None
    last_verification: VerificationSummary | None = None


class ChunkUploadOut(BaseModel):
    chunk_index: int
    size_bytes: int
    sha256: str
    replayed: bool = False


class FinalizeOut(BaseModel):
    evidence_id: UUID
    status: str
    file_sha256: str
    manifest_sha256: str
    total_chunks: int
    total_size_bytes: int


class ManifestOut(BaseModel):
    evidence_id: UUID
    manifest_sha256: str
    manifest_ok: bool
    rule: str
    reason: str
    manifest: dict[str, Any]


class VerificationCheck(BaseModel):
    ok: bool
    rule: str
    reason: str


class VerificationOut(BaseModel):
    ok: bool
    rule: str
    reason: str
    recorded_sha256: str
    calculated_sha256: str
    manifest_ok: bool
    chunks_checked: int
    checks: list[VerificationCheck]
    engine_version: str
    duration_ms: float
    # Saved with every run, so the result can be found again in the history.
    id: UUID | None = None
    verified_at: datetime | None = None
    verified_by_username: str | None = None
    severity: str = "none"
    confidence: str = "certain"
    recommended_action: str = ""


class VerificationHistoryItem(BaseModel):
    id: UUID
    evidence_id: UUID
    verified_at: datetime
    verified_by_username: str
    ok: bool
    rule: str
    reason: str
    severity: str
    confidence: str
    recommended_action: str
    recorded_sha256: str
    calculated_sha256: str
    checks: list[VerificationCheck]
    chunks_checked: int
    duration_ms: float
    engine_version: str


def _evidence_out(e: EvidenceRecord, latest: VerificationRecord | None = None) -> EvidenceOut:
    current = assess_evidence(e.status, e.rejection_rule, latest.rule if latest else None)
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
        assessment=AssessmentOut(
            rule=current.rule,
            severity=current.severity.value,
            confidence=current.confidence.value,
            recommended_action=current.recommended_action,
            basis="verification" if latest and e.status == "sealed" else "status",
        ),
        last_verification=(
            VerificationSummary(
                id=latest.id,
                ok=latest.ok,
                rule=latest.rule,
                severity=latest.severity,
                verified_at=latest.verified_at,
                verified_by_username=latest.verified_by_username,
            )
            if latest
            else None
        ),
    )


def _history_item(v: VerificationRecord) -> VerificationHistoryItem:
    return VerificationHistoryItem(
        id=v.id,
        evidence_id=v.evidence_id,
        verified_at=v.verified_at,
        verified_by_username=v.verified_by_username,
        ok=v.ok,
        rule=v.rule,
        reason=v.reason,
        severity=v.severity,
        confidence=v.confidence,
        recommended_action=v.recommended_action,
        recorded_sha256=v.recorded_sha256,
        calculated_sha256=v.calculated_sha256,
        checks=[VerificationCheck(**c) for c in v.checks],
        chunks_checked=v.chunks_checked,
        duration_ms=v.duration_ms,
        engine_version=v.engine_version,
    )


@router.get("/cases/{case_id}/evidence")
def list_evidence(
    case_id: UUID,
    principal: Annotated[Principal, Depends(require_case_permission(P.EVIDENCE_READ))],
    repository: RepositoryDep,
) -> list[EvidenceOut]:
    items = repository.list_evidence_for_case(case_id)
    latest = repository.latest_verifications_for_case(case_id)
    return [_evidence_out(e, latest.get(e.id)) for e in items]


@router.get("/cases/{case_id}/evidence/{evidence_id}/verifications")
def list_verifications(
    case_id: UUID,
    evidence_id: UUID,
    request: Request,
    principal: Annotated[Principal, Depends(require_case_permission(P.EVIDENCE_READ))],
    repository: RepositoryDep,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[VerificationHistoryItem]:
    """Every saved verification of one item, newest first, so results can be compared."""
    evidence_in_case(repository, request, principal, case_id, evidence_id)
    return [_history_item(v) for v in repository.list_verifications(evidence_id, limit)]


@router.post("/cases/{case_id}/evidence", status_code=201)
def start_upload(
    case_id: UUID,
    body: EvidenceCreateRequest,
    request: Request,
    principal: Annotated[Principal, Depends(require_case_permission(P.EVIDENCE_UPLOAD, rate_limit="evidence.intake"))],
    repository: RepositoryDep,
    settings: SettingsDep,
) -> EvidenceOut:
    policy = current_upload_policy(repository)
    check = validate_metadata(
        body.original_filename, body.media_type, body.declared_size_bytes, policy
    )
    if check.ok:
        check = validate_chunk_layout(
            body.declared_size_bytes,
            body.chunk_size_bytes,
            body.total_chunks,
            settings.max_chunk_body_bytes,
        )
    if not check.ok:
        raise audit.reject(
            repository, request, principal,
            action="evidence.intake_rejected", rule=check.rule, message=check.reason,
            target_type="case", target_id=str(case_id),
            details={
                "filename": body.original_filename,
                "media_type": body.media_type,
                "policy_config_version": policy.version,
            },
        )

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
        rule=check.rule,
        details={
            "original_filename": evidence.original_filename,
            "declared_size": evidence.declared_size_bytes,
            "total_chunks": evidence.total_chunks,
            "policy_config_version": policy.version,
        },
    )
    return _evidence_out(evidence)


@router.put("/cases/{case_id}/evidence/{evidence_id}/chunks/{chunk_index}")
async def upload_chunk(
    case_id: UUID,
    evidence_id: UUID,
    chunk_index: ChunkIndex,
    request: Request,
    principal: Annotated[Principal, Depends(require_case_permission(P.EVIDENCE_UPLOAD, rate_limit="evidence.chunk"))],
    repository: RepositoryDep,
    settings: SettingsDep,
) -> ChunkUploadOut:
    evidence = evidence_in_case(repository, request, principal, case_id, evidence_id)

    def refuse(rule: str, message: str, status: int = 400, code: ErrorCode | None = None):
        return audit.reject(
            repository, request, principal,
            action="evidence.chunk_rejected", rule=rule, message=message,
            status=status, code=code or ErrorCode.BAD_REQUEST,
            target_type="evidence", target_id=str(evidence_id),
            details={"chunk_index": chunk_index},
        )

    if evidence.status != "uploading":
        raise refuse(
            "upload.not_open", f"Evidence is already {evidence.status}.", 409, ErrorCode.CONFLICT
        )
    if chunk_index >= evidence.total_chunks:
        raise refuse("upload.chunk_index_out_of_range", "Chunk index exceeds total expected chunks.")

    data = await request.body()
    if not data:
        raise refuse("upload.chunk_empty", "Empty chunk data.")
    if len(data) > settings.max_chunk_body_bytes:
        raise refuse(
            "upload.chunk_too_large", "Chunk exceeds maximum allowed size.",
            413, ErrorCode.PAYLOAD_TOO_LARGE,
        )
    if len(data) > evidence.chunk_size_bytes:
        raise refuse(
            "upload.chunk_exceeds_declared",
            "Chunk is larger than the chunk size declared at intake.",
        )

    chunk_hash = sha256_bytes(data)

    # A chunk can be sent again (a retry after a dropped connection) but never changed.
    existing = repository.get_chunk(evidence_id, chunk_index)
    if existing is not None:
        return _replayed_or_conflict(existing, chunk_hash, request, principal, repository)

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

    # Write beside the final name, record the hash, and only then move the file into
    # place, so a racing upload of different bytes can never replace a recorded chunk.
    chunk_dir = STORAGE_DIR / evidence.storage_key
    chunk_dir.mkdir(parents=True, exist_ok=True)
    temp_path = chunk_dir / f"{chunk_index}.{uuid4().hex}.tmp"
    temp_path.write_bytes(data)
    try:
        stored = repository.save_chunk(evidence_id, chunk_index, len(data), chunk_hash)
        if not digests_match(stored.sha256, chunk_hash):
            return _replayed_or_conflict(stored, chunk_hash, request, principal, repository)
        os.replace(temp_path, chunk_dir / f"{chunk_index}.chunk")
    finally:
        temp_path.unlink(missing_ok=True)

    return ChunkUploadOut(chunk_index=chunk_index, size_bytes=len(data), sha256=chunk_hash)


def _replayed_or_conflict(
    existing: ChunkRecord,
    chunk_hash: str,
    request: Request,
    principal: Principal,
    repository: RepositoryDep,
) -> ChunkUploadOut:
    if digests_match(existing.sha256, chunk_hash):
        return ChunkUploadOut(
            chunk_index=existing.chunk_index,
            size_bytes=existing.size_bytes,
            sha256=existing.sha256,
            replayed=True,
        )
    audit.record(
        repository,
        request,
        action="evidence.chunk_conflict",
        outcome="denied",
        actor_user_id=principal.user_id,
        actor_role=principal.role,
        target_type="evidence",
        target_id=str(existing.evidence_id),
        rule="evidence.chunk_immutable",
        details={"chunk_index": existing.chunk_index, "recorded_sha256": existing.sha256},
    )
    raise conflict(
        f"Chunk {existing.chunk_index} was already received with different content "
        "and cannot be replaced."
    )


@router.post("/cases/{case_id}/evidence/{evidence_id}/finalize")
def finalize_upload(
    case_id: UUID,
    evidence_id: UUID,
    request: Request,
    principal: Annotated[Principal, Depends(require_case_permission(P.EVIDENCE_UPLOAD, rate_limit="evidence.finalize"))],
    repository: RepositoryDep,
) -> FinalizeOut:
    evidence = evidence_in_case(repository, request, principal, case_id, evidence_id)

    def refuse(rule: str, message: str, status: int, code: ErrorCode):
        return audit.reject(
            repository, request, principal,
            action="evidence.finalize_rejected", rule=rule, message=message,
            status=status, code=code, target_type="evidence", target_id=str(evidence_id),
        )

    if evidence.status != "uploading":
        raise refuse(
            "upload.not_open", f"Evidence is already {evidence.status}.", 409, ErrorCode.CONFLICT
        )

    stored_chunks = repository.list_chunks(evidence_id)
    manifest_chunks = [
        ManifestChunkRecord(index=c.chunk_index, size_bytes=c.size_bytes, sha256=c.sha256)
        for c in stored_chunks
    ]

    completeness = check_chunks_complete(manifest_chunks, evidence.total_chunks)
    if not completeness.ok:
        raise refuse(completeness.rule, completeness.reason, 400, ErrorCode.BAD_REQUEST)

    # Re-read every chunk from disk: the file hash must cover the bytes actually
    # stored, and each chunk must still match the hash recorded when it arrived.
    file_hasher = hashlib.sha256()
    recomputed = _rehash_chunks(evidence, manifest_chunks, file_hasher)
    chunk_check = verify_chunks(manifest_chunks, recomputed)
    total_bytes = sum(c.size_bytes for c in manifest_chunks)
    if chunk_check.ok and total_bytes != evidence.declared_size_bytes:
        chunk_check = CheckResult(
            False,
            "evidence.size_mismatch",
            f"Received {total_bytes} bytes but {evidence.declared_size_bytes} were declared.",
        )
    if not chunk_check.ok:
        repository.reject_evidence(evidence_id, chunk_check.rule, chunk_check.reason)
        audit.record(
            repository,
            request,
            action="evidence.intake_rejected",
            outcome="denied",
            actor_user_id=principal.user_id,
            actor_role=principal.role,
            target_type="evidence",
            target_id=str(evidence_id),
            rule=chunk_check.rule,
            details={"reason": chunk_check.reason},
        )
        raise ApiError(422, ErrorCode.VALIDATION_FAILED, chunk_check.reason)

    file_sha256 = file_hasher.hexdigest()
    manifest_data, manifest_sha256 = build_manifest(
        evidence_id=str(evidence.id),
        original_filename=evidence.original_filename,
        media_type=evidence.media_type,
        file_sha256=file_sha256,
        chunks=manifest_chunks,
    )

    try:
        repository.finalize_evidence(
            evidence_id=evidence_id,
            sha256=file_sha256,
            manifest_data=manifest_data,
            manifest_sha256=manifest_sha256,
            engine_version=ENGINE_VERSION,
            user_id=principal.user_id,
        )
    except ConcurrentModification:
        raise refuse(
            "upload.concurrent_finalize",
            "Evidence was sealed or rejected by another request.",
            409,
            ErrorCode.CONFLICT,
        ) from None

    audit.record(
        repository,
        request,
        action="evidence.sealed",
        outcome="success",
        actor_user_id=principal.user_id,
        actor_role=principal.role,
        target_type="evidence",
        target_id=str(evidence_id),
        rule=chunk_check.rule,
        details={
            "file_sha256": file_sha256,
            "manifest_sha256": manifest_sha256,
            "size_bytes": total_bytes,
            "engine_version": ENGINE_VERSION,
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


@router.get("/cases/{case_id}/evidence/{evidence_id}/manifest")
def get_manifest(
    case_id: UUID,
    evidence_id: UUID,
    request: Request,
    principal: Annotated[Principal, Depends(require_case_permission(P.EVIDENCE_READ))],
    repository: RepositoryDep,
) -> ManifestOut:
    """The SHA-256 manifest sealed at intake (FR-3), with a fresh check of its own hash.

    Lists every chunk's index, size and SHA-256 plus the whole-file hash, so anyone
    holding the original file can recompute it independently.
    """
    evidence = evidence_in_case(repository, request, principal, case_id, evidence_id)
    stored = repository.get_manifest(evidence_id) if evidence.status == "sealed" else None
    if stored is None:
        raise ApiError(
            404, ErrorCode.NOT_FOUND, f"No manifest exists; this item is {evidence.status}."
        )
    check = verify_manifest(stored["manifest"], stored["manifest_sha256"])
    if not check.ok:
        # A manifest that no longer matches its hash means the database was edited.
        audit.record(
            repository,
            request,
            action="evidence.manifest_check",
            outcome="failure",
            actor_user_id=principal.user_id,
            actor_role=principal.role,
            target_type="evidence",
            target_id=str(evidence_id),
            rule=check.rule,
            details={"reason": check.reason},
        )
    return ManifestOut(
        evidence_id=evidence_id,
        manifest_sha256=stored["manifest_sha256"],
        manifest_ok=check.ok,
        rule=check.rule,
        reason=check.reason,
        manifest=stored["manifest"],
    )


@router.post("/cases/{case_id}/evidence/{evidence_id}/verify")
def verify_evidence(
    case_id: UUID,
    evidence_id: UUID,
    request: Request,
    principal: Annotated[Principal, Depends(require_case_permission(P.EVIDENCE_VERIFY, rate_limit="evidence.verify"))],
    repository: RepositoryDep,
) -> VerificationOut:
    evidence = evidence_in_case(repository, request, principal, case_id, evidence_id)
    if evidence.status != "sealed" or not evidence.sha256:
        raise audit.reject(
            repository, request, principal,
            action="evidence.verify", rule="evidence.not_sealed",
            message=f"Only sealed evidence can be verified; this item is {evidence.status}.",
            status=400, code=ErrorCode.BAD_REQUEST,
            target_type="evidence", target_id=str(evidence_id),
        )

    result = run_verification(repository, evidence)
    ok, decisive, checks = result.ok, result.decisive, result.checks
    calculated, duration_ms = result.calculated_sha256, result.duration_ms
    assessment = assess(decisive.rule)
    saved = repository.record_verification(
        NewVerification(
            evidence_id=evidence_id,
            verified_by=principal.user_id,
            ok=ok,
            rule=decisive.rule,
            reason=decisive.reason,
            severity=assessment.severity.value,
            confidence=assessment.confidence.value,
            recommended_action=assessment.recommended_action,
            recorded_sha256=evidence.sha256,
            calculated_sha256=calculated,
            checks=[{"ok": c.ok, "rule": c.rule, "reason": c.reason} for c in checks],
            chunks_checked=result.chunks_checked,
            duration_ms=duration_ms,
            engine_version=ENGINE_VERSION,
        )
    )

    audit.record(
        repository,
        request,
        action="evidence.verify",
        outcome="success" if ok else "failure",
        actor_user_id=principal.user_id,
        actor_role=principal.role,
        target_type="evidence",
        target_id=str(evidence_id),
        rule=decisive.rule,
        details={
            "matches": ok,
            "calculated": calculated,
            "checks": {c.rule: c.ok for c in checks},
            "duration_ms": duration_ms,
            "severity": assessment.severity.value,
            "verification_id": str(saved.id),
        },
    )

    return VerificationOut(
        ok=ok,
        rule=decisive.rule,
        reason=decisive.reason,
        recorded_sha256=evidence.sha256,
        calculated_sha256=calculated,
        manifest_ok=result.manifest_ok,
        chunks_checked=result.chunks_checked,
        checks=[VerificationCheck(ok=c.ok, rule=c.rule, reason=c.reason) for c in checks],
        engine_version=ENGINE_VERSION,
        duration_ms=duration_ms,
        id=saved.id,
        verified_at=saved.verified_at,
        verified_by_username=saved.verified_by_username,
        severity=assessment.severity.value,
        confidence=assessment.confidence.value,
        recommended_action=assessment.recommended_action,
    )


@dataclass(frozen=True)
class VerificationResult:
    ok: bool
    decisive: CheckResult
    checks: list[CheckResult]
    calculated_sha256: str
    manifest_ok: bool
    chunks_checked: int
    duration_ms: float


def run_verification(repository: RepositoryDep, evidence: EvidenceRecord) -> VerificationResult:
    """Re-hash sealed evidence from storage and compare it with every record of it.

    Three independent checks: the whole-file SHA-256, each chunk's SHA-256, and the
    manifest's own hash. The decisive one is the most specific failure.
    """
    started = time.perf_counter()
    recorded = [
        ManifestChunkRecord(index=c.chunk_index, size_bytes=c.size_bytes, sha256=c.sha256)
        for c in repository.list_chunks(evidence.id)
    ]
    file_hasher = hashlib.sha256()
    recomputed = _rehash_chunks(evidence, recorded, file_hasher)
    calculated = file_hasher.hexdigest() if all(recomputed) else ""

    chunk_check = verify_chunks(recorded, recomputed)
    if calculated and evidence.sha256 and digests_match(calculated, evidence.sha256):
        file_check = CheckResult(
            True, "evidence.hash_intact", "Evidence SHA-256 matches the sealed record."
        )
    else:
        file_check = CheckResult(
            False,
            "evidence.hash_mismatch",
            "The stored file no longer matches the SHA-256 recorded when it was sealed.",
        )
    manifest = repository.get_manifest(evidence.id)
    if manifest is None:
        manifest_check = CheckResult(
            False, "manifest.missing", "No manifest was recorded for this item."
        )
    else:
        manifest_check = verify_manifest(manifest["manifest"], manifest["manifest_sha256"])
        if manifest_check.ok and manifest["manifest"].get("file_sha256") != evidence.sha256:
            manifest_check = CheckResult(
                False,
                "manifest.hash_disagrees",
                "The manifest and evidence record name different hashes.",
            )

    checks = [file_check, chunk_check, manifest_check]
    decisive = next(
        (c for c in (chunk_check, manifest_check, file_check) if not c.ok), file_check
    )
    return VerificationResult(
        ok=all(c.ok for c in checks),
        decisive=decisive,
        checks=checks,
        calculated_sha256=calculated,
        manifest_ok=manifest_check.ok,
        chunks_checked=len(recorded),
        duration_ms=round((time.perf_counter() - started) * 1000, 2),
    )


def evidence_in_case(
    repository: RepositoryDep,
    request: Request,
    principal: Principal,
    case_id: UUID,
    evidence_id: UUID,
) -> EvidenceRecord:
    """Load an item only through the case the caller was authorised for.

    The role check covered the case in the URL. An item ID from a different case is
    refused and logged, because it is an attempt to reach evidence through a case
    the caller does have access to.
    """
    evidence = repository.get_evidence(evidence_id)
    if not evidence or evidence.case_id != case_id:
        raise audit.reject(
            repository, request, principal,
            action="evidence.lookup", rule="evidence.not_in_case",
            message="Evidence not found.", status=404, code=ErrorCode.NOT_FOUND,
            target_type="case", target_id=str(case_id),
            details={"evidence_id": str(evidence_id)},
        )
    return evidence


def _rehash_chunks(
    evidence: EvidenceRecord, chunks: list[ManifestChunkRecord], file_hasher: Any
) -> list[ManifestChunkRecord | None]:
    """Hash each stored chunk file, feeding the whole-file hasher as it goes."""
    chunk_dir = STORAGE_DIR / evidence.storage_key
    out: list[ManifestChunkRecord | None] = []
    for c in sorted(chunks, key=lambda x: x.index):
        chunk_file = chunk_dir / f"{c.index}.chunk"
        if not chunk_file.is_file():
            out.append(None)
            continue
        data = chunk_file.read_bytes()
        file_hasher.update(data)
        out.append(ManifestChunkRecord(index=c.index, size_bytes=len(data), sha256=sha256_bytes(data)))
    return out


def current_upload_policy(repository: RepositoryDep) -> UploadPolicy:
    """The admin's newest intake policy, or the engine defaults if none was saved."""
    config = repository.get_policy_config()
    if config is None:
        return UploadPolicy()
    return UploadPolicy.from_config(
        config.version, config.max_upload_bytes, config.allowed_extensions
    )

