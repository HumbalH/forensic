from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Request, Response
from pydantic import BaseModel, ConfigDict, StringConstraints, field_validator

from app.api.deps import (
    SESSION_COOKIE,
    LoginIpLimiterDep,
    LoginLimiterDep,
    PrincipalDep,
    RepositoryDep,
    SettingsDep,
)
from app.services import audit
from app.services import auth as auth_service
from security_engine.credentials import (
    MAX_PASSWORD_LENGTH,
    USERNAME_PATTERN,
    csrf_token_for,
    hash_session_token,
)
from security_engine.policy import permissions_for

# Login routes are public. Everything else on this router goes in `protected`.
public_router = APIRouter(prefix="/auth", tags=["auth"])
protected_router = APIRouter(prefix="/auth", tags=["auth"])


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # The same format accounts are created with, so nothing else can match a user.
    username: Annotated[str, StringConstraints(pattern=USERNAME_PATTERN)]
    # Only an upper bound here. Strength rules apply when a password is set, and
    # hashing an unbounded input would be a denial-of-service risk.
    password: Annotated[str, StringConstraints(min_length=1, max_length=MAX_PASSWORD_LENGTH)]

    @field_validator("username", mode="before")
    @classmethod
    def normalize_username(cls, value: object) -> object:
        # Before the pattern check, so "Alice " signs in as "alice".
        return value.strip().lower() if isinstance(value, str) else value


class UserOut(BaseModel):
    id: UUID
    username: str
    role: str
    permissions: list[str]


class SessionOut(BaseModel):
    user: UserOut
    csrf_token: str
    expires_at: datetime | None = None


def _user_out(user_id: UUID, username: str, role: str) -> UserOut:
    return UserOut(id=user_id, username=username, role=role, permissions=permissions_for(role))


@public_router.post("/login")
def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    repository: RepositoryDep,
    limiter: LoginLimiterDep,
    ip_limiter: LoginIpLimiterDep,
    settings: SettingsDep,
) -> SessionOut:
    result = auth_service.login(
        repository, limiter, settings, request, body.username, body.password,
        ip_limiter=ip_limiter,
    )
    response.set_cookie(
        key=SESSION_COOKIE,
        value=result.session_token,
        max_age=settings.session_ttl_minutes * 60,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
        path="/",
    )
    return SessionOut(
        user=_user_out(result.user.id, result.user.username, result.user.role),
        csrf_token=result.csrf_token,
        expires_at=result.expires_at,
    )


@protected_router.post("/logout", status_code=204)
def logout(
    principal: PrincipalDep,
    request: Request,
    response: Response,
    repository: RepositoryDep,
    settings: SettingsDep,
) -> None:
    repository.revoke_session(hash_session_token(principal.session_token))
    audit.record(
        repository,
        request,
        action="auth.logout",
        outcome="success",
        actor_user_id=principal.user_id,
        actor_role=principal.role,
    )
    response.delete_cookie(
        SESSION_COOKIE,
        path="/",
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
    )


@protected_router.get("/me")
def me(principal: PrincipalDep, settings: SettingsDep) -> SessionOut:
    """Who is signed in. Also how the browser gets its CSRF token back after a reload."""
    return SessionOut(
        user=_user_out(principal.user_id, principal.username, principal.role),
        csrf_token=csrf_token_for(
            principal.session_token, settings.csrf_secret.get_secret_value().encode()
        ),
    )
