"""Chain-of-custody transfer and verification routes (FR-4)."""

from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.api.deps import (
    Principal,
    PrincipalDep,
    RepositoryDep,
    require_case_permission,
)
from app.core.errors import ApiError, ErrorCode
from app.repositories.base import CustodyConflict
from app.services import audit
from security_engine.custody import verify_custody_chain
from security_engine.policy import Permission as P, decide, effective_case_role

router = APIRouter(tags=["custody"])


class CustodyTransferRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    to_user_id: UUID
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=1000)]


class CustodyEventOut(BaseModel):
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


class CustodyLogOut(BaseModel):
    chain_intact: bool
    chain_rule: str
    events: list[CustodyEventOut]


@router.get("/cases/{case_id}/evidence/{evidence_id}/custody")
def list_custody(
    case_id: UUID,
    evidence_id: UUID,
    principal: Annotated[Principal, Depends(require_case_permission(P.CUSTODY_READ))],
    repository: RepositoryDep,
) -> CustodyLogOut:
    evidence = repository.get_evidence(evidence_id)
    if not evidence or evidence.case_id != case_id:
        raise ApiError(404, ErrorCode.NOT_FOUND, "Evidence not found.")

    events = repository.list_custody_events(evidence_id)
    raw_dicts = [
        {
            "sequence_no": e.sequence_no,
            "evidence_id": e.evidence_id,
            "event_type": e.event_type,
            "from_user_id": e.from_user_id,
            "to_user_id": e.to_user_id,
            "reason": e.reason,
            "evidence_sha256": e.evidence_sha256,
            "previous_hash": e.previous_hash,
            "event_hash": e.event_hash,
            "occurred_at": e.occurred_at,
        }
        for e in events
    ]
    check, _ = verify_custody_chain(raw_dicts)

    return CustodyLogOut(
        chain_intact=check.ok,
        chain_rule=check.rule,
        events=[
            CustodyEventOut(
                id=e.id,
                evidence_id=e.evidence_id,
                sequence_no=e.sequence_no,
                event_type=e.event_type,
                from_user_id=e.from_user_id,
                to_user_id=e.to_user_id,
                reason=e.reason,
                evidence_sha256=e.evidence_sha256,
                previous_hash=e.previous_hash,
                event_hash=e.event_hash,
                recorded_by=e.recorded_by,
                occurred_at=e.occurred_at,
            )
            for e in events
        ],
    )


@router.post("/cases/{case_id}/evidence/{evidence_id}/custody", status_code=201)
def transfer_custody(
    case_id: UUID,
    evidence_id: UUID,
    body: CustodyTransferRequest,
    request: Request,
    principal: Annotated[Principal, Depends(require_case_permission(P.CUSTODY_TRANSFER))],
    repository: RepositoryDep,
) -> CustodyEventOut:
    evidence = repository.get_evidence(evidence_id)
    if not evidence or evidence.case_id != case_id:
        raise ApiError(404, ErrorCode.NOT_FOUND, "Evidence not found.")
    if evidence.status != "sealed" or not evidence.sha256:
        raise ApiError(400, ErrorCode.BAD_REQUEST, "Only sealed evidence can undergo custody transfer.")
    if evidence.current_custodian_id != principal.user_id:
        raise ApiError(403, ErrorCode.FORBIDDEN, "Only the current custodian can transfer this evidence.")
    if body.to_user_id == principal.user_id:
        raise ApiError(400, ErrorCode.BAD_REQUEST, "Cannot transfer custody to yourself.")

    # The recipient must be able to hold evidence on this case: an active account
    # acting as an analyst here. Unknown and ineligible users get the same answer.
    recipient = repository.get_user_by_id(body.to_user_id)
    recipient_role = (
        effective_case_role(recipient.role, repository.get_case_role(case_id, recipient.id))
        if recipient and recipient.is_active
        else None
    )
    eligibility = decide(recipient_role, P.CUSTODY_TRANSFER)
    if not eligibility.allowed:
        audit.record(
            repository,
            request,
            action="custody.transfer",
            outcome="denied",
            actor_user_id=principal.user_id,
            actor_role=principal.role,
            target_type="evidence",
            target_id=str(evidence_id),
            rule="custody.recipient_ineligible",
            details={"to_user_id": str(body.to_user_id), "policy_rule": eligibility.rule},
        )
        raise ApiError(
            422,
            ErrorCode.VALIDATION_FAILED,
            "The recipient must be an active analyst on this case.",
        )

    try:
        event = repository.append_custody_event(
            evidence_id=evidence_id,
            event_type="transfer",
            from_user_id=principal.user_id,
            to_user_id=body.to_user_id,
            reason=body.reason,
            evidence_sha256=evidence.sha256,
            recorded_by=principal.user_id,
            expected_custodian_id=principal.user_id,
        )
    except CustodyConflict:
        audit.record(
            repository,
            request,
            action="custody.transfer",
            outcome="denied",
            actor_user_id=principal.user_id,
            actor_role=principal.role,
            target_type="evidence",
            target_id=str(evidence_id),
            rule="custody.custodian_changed",
            details={"to_user_id": str(body.to_user_id)},
        )
        raise ApiError(
            409,
            ErrorCode.CONFLICT,
            "Custody of this evidence changed while the transfer was being made. Reload and try again.",
        ) from None

    audit.record(
        repository,
        request,
        action="custody.transfer",
        outcome="success",
        actor_user_id=principal.user_id,
        actor_role=principal.role,
        target_type="evidence",
        target_id=str(evidence_id),
        details={
            "from_user_id": str(principal.user_id),
            "to_user_id": str(body.to_user_id),
            "sequence_no": event.sequence_no,
            "reason": body.reason,
        },
    )

    return CustodyEventOut(
        id=event.id,
        evidence_id=event.evidence_id,
        sequence_no=event.sequence_no,
        event_type=event.event_type,
        from_user_id=event.from_user_id,
        to_user_id=event.to_user_id,
        reason=event.reason,
        evidence_sha256=event.evidence_sha256,
        previous_hash=event.previous_hash,
        event_hash=event.event_hash,
        recorded_by=event.recorded_by,
        occurred_at=event.occurred_at,
    )

