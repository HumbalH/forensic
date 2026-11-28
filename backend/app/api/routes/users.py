"""Admin user management routes."""

from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, StringConstraints

from app.api.deps import Principal, RepositoryDep, require_permission
from app.core.errors import ApiError, ErrorCode
from app.repositories.base import DuplicateRecord, UserRecord
from app.services import audit
from security_engine.credentials import check_password_strength, hash_password
from security_engine.policy import Permission as P, Role

router = APIRouter(tags=["users"])


class UserCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^[a-z0-9._-]{3,64}$")]
    password: str
    role: Annotated[str, StringConstraints(pattern=r"^(admin|analyst|viewer)$")]


class UserOut(BaseModel):
    id: UUID
    username: str
    role: str
    is_active: bool


@router.post("/admin/users", status_code=201)
def create_user(
    body: UserCreateRequest,
    request: Request,
    principal: Annotated[Principal, Depends(require_permission(P.USER_MANAGE, rate_limit="user.create"))],
    repository: RepositoryDep,
) -> UserOut:
    strength = check_password_strength(body.password)
    if not strength.ok:
        raise ApiError(422, ErrorCode.VALIDATION_FAILED, strength.reason)

    try:
        user = repository.create_user(
            body.username.lower(), hash_password(body.password), body.role
        )
        audit.record(
            repository,
            request,
            action="user.create",
            outcome="success",
            actor_user_id=principal.user_id,
            actor_role=principal.role,
            target_type="user",
            target_id=str(user.id),
            details={"username": user.username, "role": user.role},
        )
        return UserOut(id=user.id, username=user.username, role=user.role, is_active=user.is_active)
    except DuplicateRecord:
        raise ApiError(400, ErrorCode.BAD_REQUEST, "Username is already taken.")


@router.get("/admin/users")
def list_users(
    principal: Annotated[Principal, Depends(require_permission(P.USER_MANAGE))],
    repository: RepositoryDep,
) -> list[UserOut]:
    users = repository.list_users()
    return [
        UserOut(id=u.id, username=u.username, role=u.role, is_active=u.is_active)
        for u in users
    ]

