from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel

from app.api.deps import Principal, RepositoryDep, require_permission
from app.services import audit
from security_engine.audit_chain import verify_chain
from security_engine.policy import Permission

router = APIRouter(prefix="/audit", tags=["audit"])

AuditReader = Annotated[Principal, Depends(require_permission(Permission.AUDIT_READ))]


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
        details={"returned": len(rows)},
    )
    return [AuditEntryOut(**row) for row in rows]


@router.get("/verify")
def verify_audit_chain(
    principal: AuditReader, request: Request, repository: RepositoryDep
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
