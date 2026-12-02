"""Chain-of-custody transfer and verification routes (FR-4)."""

from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.api.deps import (
    Principal,
    RepositoryDep,
    require_case_permission,
)
from app.api.routes.evidence import evidence_in_case
from app.core.errors import ErrorCode
from app.repositories.base import ConcurrentModification
from app.services import audit
from security_engine.custody import validate_transfer, verify_custody_chain
from security_engine.policy import Permission as P
from security_engine.text_validation import validate_free_text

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
    request: Request,
    principal: Annotated[Principal, Depends(require_case_permission(P.CUSTODY_READ))],
    repository: RepositoryDep,
) -> CustodyLogOut:
    evidence_in_case(repository, request, principal, case_id, evidence_id)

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
    if not check.ok:
        # Reads are not logged, but a broken chain is a finding someone must see.
        audit.record(
            repository,
            request,
            action="custody.chain_check",
            outcome="failure",
            actor_user_id=principal.user_id,
            actor_role=principal.role,
            target_type="evidence",
            target_id=str(evidence_id),
            rule=check.rule,
            details={"reason": check.reason},
        )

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
    principal: Annotated[Principal, Depends(require_case_permission(P.CUSTODY_TRANSFER, rate_limit="custody.transfer"))],
    repository: RepositoryDep,
) -> CustodyEventOut:
    evidence = evidence_in_case(repository, request, principal, case_id, evidence_id)

    reason_check = validate_free_text(
        body.reason, "transfer reason", min_length=3, max_length=1000, multiline=True
    )
    if not reason_check.ok:
        raise audit.reject(
            repository, request, principal,
            action="custody.transfer", rule=reason_check.rule, message=reason_check.reason,
            target_type="evidence", target_id=str(evidence_id),
            details={"to_user_id": str(body.to_user_id)},
        )

    recipient = repository.get_user_by_id(body.to_user_id)
    decision = validate_transfer(
        evidence_status=evidence.status,
        current_custodian_id=evidence.current_custodian_id,
        requester_id=principal.user_id,
        recipient_id=body.to_user_id,
        recipient_active=recipient.is_active if recipient else None,
        recipient_case_role=repository.get_case_role(case_id, body.to_user_id),
    )
    if not decision.ok:
        not_holder = decision.rule == "custody.not_custodian"
        raise audit.reject(
            repository, request, principal,
            action="custody.transfer", rule=decision.rule, message=decision.reason,
            status=403 if not_holder else 422,
            code=ErrorCode.FORBIDDEN if not_holder else ErrorCode.VALIDATION_FAILED,
            target_type="evidence", target_id=str(evidence_id),
            details={"to_user_id": str(body.to_user_id)},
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
    except ConcurrentModification:
        raise audit.reject(
            repository, request, principal,
            action="custody.transfer", rule="custody.concurrent_change",
            message="Custody changed while this transfer was being made. Reload and try again.",
            status=409, code=ErrorCode.CONFLICT,
            target_type="evidence", target_id=str(evidence_id),
            details={"to_user_id": str(body.to_user_id)},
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
            "event_hash": event.event_hash,
        },
        rule=decision.rule,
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
