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
from security_engine.credentials import USERNAME_PATTERN, check_password_strength, hash_password
from security_engine.policy import Permission as P, Role

router = APIRouter(tags=["users"])


class UserCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: Annotated[str, StringConstraints(strip_whitespace=True, pattern=USERNAME_PATTERN)]
    # The real rules are in check_password_strength; the cap only bounds the request.
    password: Annotated[str, StringConstraints(max_length=1024)]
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
    # Only the username and role are logged on refusal; never the password.
    refused = {"username": body.username, "role": body.role}
    strength = check_password_strength(body.password)
    if not strength.ok:
        raise audit.reject(
            repository, request, principal,
            action="user.create", rule=strength.rule, message=strength.reason,
            target_type="user", details=refused,
        )

    try:
        user = repository.create_user(body.username, hash_password(body.password), body.role)
    except DuplicateRecord:
        raise audit.reject(
            repository, request, principal,
            action="user.create", rule="user.username_taken",
            message="Username is already taken.", status=409, code=ErrorCode.CONFLICT,
            target_type="user", details=refused,
        ) from None

    audit.record(
        repository,
        request,
        action="user.create",
        outcome="success",
        actor_user_id=principal.user_id,
        actor_role=principal.role,
        target_type="user",
        target_id=str(user.id),
        rule=strength.rule,
        details={"username": user.username, "role": user.role},
    )
    return UserOut(id=user.id, username=user.username, role=user.role, is_active=user.is_active)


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

