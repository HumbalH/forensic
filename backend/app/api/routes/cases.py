"""Case management routes (FR-1)."""

from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, StringConstraints

from app.api.deps import (
    Principal,
    PrincipalDep,
    RepositoryDep,
    require_case_permission,
    require_permission,
)
from app.core.errors import ApiError, ErrorCode
from app.repositories.base import CaseMemberRecord, CaseRecord, DuplicateRecord
from app.services import audit
from security_engine.policy import Permission as P
from security_engine.text_validation import validate_free_text

router = APIRouter(tags=["cases"])


class CaseCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_number: Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^[A-Za-z0-9-]{1,40}$")]
    title: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]


class CaseOut(BaseModel):
    id: UUID
    case_number: str
    title: str
    status: str
    created_by: UUID
    created_at: datetime


class CaseMemberOut(BaseModel):
    case_id: UUID
    user_id: UUID
    username: str
    role: str


class CaseDetailOut(CaseOut):
    members: list[CaseMemberOut]


class CaseMemberAddRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: UUID
    role: Annotated[str, StringConstraints(pattern=r"^(analyst|viewer)$")]


@router.post("/cases", status_code=201)
def create_case(
    body: CaseCreateRequest,
    request: Request,
    principal: Annotated[Principal, Depends(require_permission(P.CASE_CREATE, rate_limit="case.create"))],
    repository: RepositoryDep,
) -> CaseOut:
    title_check = validate_free_text(body.title, "case title", min_length=1, max_length=200)
    if not title_check.ok:
        raise audit.reject(
            repository, request, principal,
            action="case.create", rule=title_check.rule, message=title_check.reason,
            details={"case_number": body.case_number},
        )
    try:
        case = repository.create_case(body.case_number, body.title, principal.user_id)
    except DuplicateRecord:
        raise audit.reject(
            repository, request, principal,
            action="case.create", rule="case.number_taken",
            message=f"Case number '{body.case_number}' already exists.",
            status=409, code=ErrorCode.CONFLICT,
            details={"case_number": body.case_number},
        ) from None

    # An analyst who opens a case works on it, so they join it as its first analyst.
    if principal.role == "analyst":
        repository.add_case_member(case.id, principal.user_id, "analyst", principal.user_id)

    audit.record(
        repository,
        request,
        action="case.create",
        outcome="success",
        actor_user_id=principal.user_id,
        actor_role=principal.role,
        target_type="case",
        target_id=str(case.id),
        rule="case.created",
        details={"case_number": case.case_number, "title": case.title},
    )
    return CaseOut(
        id=case.id,
        case_number=case.case_number,
        title=case.title,
        status=case.status,
        created_by=case.created_by,
        created_at=case.created_at,
    )


@router.get("/cases")
def list_cases(
    principal: PrincipalDep,
    repository: RepositoryDep,
) -> list[CaseOut]:
    cases = repository.list_cases_for_user(principal.user_id, principal.role)
    return [
        CaseOut(
            id=c.id,
            case_number=c.case_number,
            title=c.title,
            status=c.status,
            created_by=c.created_by,
            created_at=c.created_at,
        )
        for c in cases
    ]


@router.get("/cases/{case_id}")
def get_case(
    case_id: UUID,
    request: Request,
    principal: Annotated[Principal, Depends(require_case_permission(P.CASE_READ))],
    repository: RepositoryDep,
) -> CaseDetailOut:
    case = repository.get_case(case_id)
    if not case:
        raise ApiError(404, ErrorCode.NOT_FOUND, "Case not found.")

    members = repository.list_case_members(case_id)
    return CaseDetailOut(
        id=case.id,
        case_number=case.case_number,
        title=case.title,
        status=case.status,
        created_by=case.created_by,
        created_at=case.created_at,
        members=[
            CaseMemberOut(
                case_id=m.case_id,
                user_id=m.user_id,
                username=m.username,
                role=m.role,
            )
            for m in members
        ],
    )


@router.post("/cases/{case_id}/members", status_code=201)
def add_case_member(
    case_id: UUID,
    body: CaseMemberAddRequest,
    request: Request,
    principal: Annotated[
        Principal,
        Depends(require_case_permission(P.CASE_MANAGE_MEMBERS, rate_limit="case.member_add")),
    ],
    repository: RepositoryDep,
) -> CaseMemberOut:
    def refuse(rule: str, message: str, status: int = 422, code: ErrorCode | None = None):
        return audit.reject(
            repository, request, principal,
            action="case.member_add", rule=rule, message=message, status=status, code=code,
            target_type="case", target_id=str(case_id),
            details={"member_user_id": str(body.user_id), "role": body.role},
        )

    if repository.get_case(case_id) is None:
        raise refuse("case.not_found", "Case not found.", 404, ErrorCode.NOT_FOUND)
    target_user = repository.get_user_by_id(body.user_id)
    if not target_user or not target_user.is_active:
        raise refuse("case.member_unavailable", "User not found.", 404, ErrorCode.NOT_FOUND)
    if target_user.role == "admin":
        # Admins already see every case; membership would not change their rights.
        raise refuse("case.member_is_admin", "Administrators are not added to cases.")
    if target_user.role == "viewer" and body.role != "viewer":
        raise refuse("case.viewer_role_only", "A viewer account can only be a viewer on a case.")

    previous_role = repository.get_case_role(case_id, body.user_id)
    if previous_role == body.role:
        raise refuse(
            "case.member_exists",
            f"{target_user.username} is already {body.role} on this case.",
            409,
            ErrorCode.CONFLICT,
        )

    repository.add_case_member(case_id, body.user_id, body.role, principal.user_id)
    audit.record(
        repository,
        request,
        action="case.member_add" if previous_role is None else "case.member_role_change",
        outcome="success",
        actor_user_id=principal.user_id,
        actor_role=principal.role,
        target_type="case",
        target_id=str(case_id),
        rule="case.member_added" if previous_role is None else "case.member_role_changed",
        details={
            "member_user_id": str(body.user_id),
            "role": body.role,
            "previous_role": previous_role,
        },
    )
    return CaseMemberOut(
        case_id=case_id,
        user_id=target_user.id,
        username=target_user.username,
        role=body.role,
    )
