from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import BaseModel

from app.api.deps import Principal, RepositoryDep, require_permission
from app.services import audit
from security_engine.audit_chain import verify_chain
from security_engine.policy import Permission

router = APIRouter(prefix="/audit", tags=["audit"])

AuditReader = Annotated[Principal, Depends(require_permission(Permission.AUDIT_READ))]
AuditVerifier = Annotated[
    Principal, Depends(require_permission(Permission.AUDIT_READ, rate_limit="audit.verify"))
]
AuditExporter = Annotated[
    Principal, Depends(require_permission(Permission.AUDIT_READ, rate_limit="audit.export"))
]


class AuditEntryOut(BaseModel):
    sequence_no: int
    occurred_at: datetime
    actor_user_id: str | None
    actor_role: str | None
    action: str
    outcome: str
    target_type: str | None
    target_id: str | None
    request_id: str | None
    source_ip: str | None
    rule: str | None
    policy_version: str | None
    details: dict[str, Any]
    previous_hash: str | None
    entry_hash: str


class ChainVerificationOut(BaseModel):
    ok: bool
    rule: str
    reason: str
    entries_checked: int


@router.get("/events")
def list_events(
    principal: AuditReader,
    request: Request,
    repository: RepositoryDep,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    before_sequence: Annotated[int | None, Query(ge=1)] = None,
    action: Annotated[str | None, Query(pattern=r"^[a-z_]+(\.[a-z_]+)+$", max_length=64)] = None,
) -> list[AuditEntryOut]:
    rows = repository.list_audit(limit=limit, before_sequence=before_sequence, action=action)
    audit.record(
        repository,
        request,
        action="audit.read",
        outcome="success",
        actor_user_id=principal.user_id,
        actor_role=principal.role,
        rule="audit.read_allowed",
        # What was asked for, so a reviewer can tell a page-through from a targeted search.
        details={
            "returned": len(rows),
            "limit": limit,
            "before_sequence": before_sequence,
            "action_filter": action,
        },
    )
    return [AuditEntryOut(**row) for row in rows]


@router.get("/verify")
def verify_audit_chain(
    principal: AuditVerifier, request: Request, repository: RepositoryDep
) -> ChainVerificationOut:
    """Re-hash the whole log and report the first entry that does not check out."""
    result, checked = verify_chain(repository.iter_audit_chain())
    audit.record(
        repository,
        request,
        action="audit.verify",
        outcome="success" if result.ok else "failure",
        actor_user_id=principal.user_id,
        actor_role=principal.role,
        rule=result.rule,
        details={"entries_checked": checked},
    )
    return ChainVerificationOut(
        ok=result.ok, rule=result.rule, reason=result.reason, entries_checked=checked
    )


class AuditExportOut(BaseModel):
    exported_at: datetime
    exported_by: str
    hash_algorithm: str
    chain_genesis: None
    verification: ChainVerificationOut
    entries: list[AuditEntryOut]


@router.get("/export")
def export_audit(
    principal: AuditExporter, request: Request, repository: RepositoryDep
) -> Response:
    """The whole log with its verification result, as a downloadable JSON file.

    Each entry carries previous_hash and entry_hash, so anyone holding the file can
    re-run the chain check offline without trusting this server.
    """
    entries = list(repository.iter_audit_chain())
    result, checked = verify_chain(entries)
    exported_at = datetime.now(UTC)
    body = AuditExportOut(
        exported_at=exported_at,
        exported_by=principal.username,
        hash_algorithm="sha256",
        chain_genesis=None,
        verification=ChainVerificationOut(
            ok=result.ok, rule=result.rule, reason=result.reason, entries_checked=checked
        ),
        entries=[AuditEntryOut(**row) for row in entries],
    )
    audit.record(
        repository,
        request,
        action="audit.export",
        outcome="success" if result.ok else "failure",
        actor_user_id=principal.user_id,
        actor_role=principal.role,
        rule=result.rule,
        details={"entries_exported": checked},
    )
    filename = f"forensicvault-audit-{exported_at.strftime('%Y%m%dT%H%M%SZ')}.json"
    return Response(
        content=body.model_dump_json(indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
