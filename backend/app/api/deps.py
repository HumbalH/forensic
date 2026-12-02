"""Authentication and role checks, applied to routes as dependencies.

These are dependencies rather than ASGI middleware because a role check needs to
know which route matched and its path parameters (such as case_id), which is only
known after routing. Deny-by-default is enforced in api/router.py and tested in
tests/test_authorization.py.
"""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated
from uuid import UUID

from fastapi import Depends, Request

from app.core.config import Settings
from app.core.errors import ApiError, ErrorCode, auth_required, forbidden
from app.repositories.base import Repository
from app.services import audit
from security_engine.credentials import hash_session_token, verify_csrf_token
from security_engine.policy import Permission, PolicyDecision, decide, effective_case_role
from security_engine.rate_limit import ActionRateLimiter, FailureLimiter

SESSION_COOKIE = "fv_session"
CSRF_HEADER = "X-CSRF-Token"
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


@dataclass(frozen=True)
class Principal:
    user_id: UUID
    username: str
    role: str
    session_token: str


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_repository(request: Request) -> Repository:
    return request.app.state.repository


def get_login_limiter(request: Request) -> FailureLimiter:
    return request.app.state.login_limiter


SettingsDep = Annotated[Settings, Depends(get_settings)]
RepositoryDep = Annotated[Repository, Depends(get_repository)]
LoginLimiterDep = Annotated[FailureLimiter, Depends(get_login_limiter)]


def get_login_ip_limiter(request: Request) -> FailureLimiter:
    return request.app.state.login_ip_limiter


LoginIpLimiterDep = Annotated[FailureLimiter, Depends(get_login_ip_limiter)]


def get_principal(
    request: Request, repository: RepositoryDep, settings: SettingsDep
) -> Principal:
    """Resolve the session cookie to a user, and check CSRF on state-changing requests."""
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise auth_required()

    session = repository.get_live_session(hash_session_token(token))
    if session is None:
        raise auth_required()

    # Done here so that no state-changing route can forget it.
    if request.method not in _SAFE_METHODS and not verify_csrf_token(
        request.headers.get(CSRF_HEADER), token, settings.csrf_secret.get_secret_value().encode()
    ):
        audit.record(
            repository,
            request,
            action="auth.csrf",
            outcome="denied",
            actor_user_id=session.user_id,
            actor_role=session.role,
            rule="auth.csrf_token_invalid",
            details={"method": request.method, "route": _route_of(request)},
        )
        raise ApiError(403, ErrorCode.CSRF_FAILED, "The request could not be verified.")

    return Principal(session.user_id, session.username, session.role, token)


PrincipalDep = Annotated[Principal, Depends(get_principal)]


def _route_of(request: Request) -> str:
    """The route's pattern, not the raw path, so client input stays out of the log."""
    route = request.scope.get("route")
    return getattr(route, "path", "unmatched")


def _deny(
    repository: Repository,
    request: Request,
    principal: Principal,
    permission: Permission,
    decision: PolicyDecision,
    target_type: str | None = None,
    target_id: str | None = None,
) -> ApiError:
    audit.record(
        repository,
        request,
        action="access.denied",
        outcome="denied",
        actor_user_id=principal.user_id,
        actor_role=principal.role,
        target_type=target_type,
        target_id=target_id,
        decision=decision,
        details={
            "permission": permission.value,
            "method": request.method,
            "route": _route_of(request),
        },
    )
    return forbidden()


def enforce_rate_limit(
    request: Request,
    repository: Repository,
    principal: Principal,
    action: str,
    target_type: str | None = None,
    target_id: str | None = None,
) -> None:
    """Count this request against the user's budget for a sensitive action.

    Runs after the role check, so a denied request is answered 403 and never uses up
    the budget of someone allowed to act.
    """
    limiter: ActionRateLimiter = request.app.state.action_limiter
    decision = limiter.hit(action, str(principal.user_id))
    if decision.allowed:
        return
    if decision.first_refusal:
        audit.record(
            repository,
            request,
            action="rate_limit.exceeded",
            outcome="denied",
            actor_user_id=principal.user_id,
            actor_role=principal.role,
            target_type=target_type,
            target_id=target_id,
            rule=decision.rule,
            details={
                "limited_action": action,
                "limit": decision.limit,
                "window_seconds": decision.window_seconds,
                "route": _route_of(request),
            },
        )
    raise ApiError(
        429,
        ErrorCode.RATE_LIMITED,
        f"Too many requests for this action. Try again in {decision.retry_after_seconds} seconds.",
        headers={"Retry-After": str(decision.retry_after_seconds)},
    )


def require_permission(
    permission: Permission, rate_limit: str | None = None
) -> Callable[..., Principal]:
    """Require a system-wide permission, decided by the user's account role.

    With rate_limit, also count the request against that action's per-user budget.
    """

    def check(request: Request, principal: PrincipalDep, repository: RepositoryDep) -> Principal:
        decision = decide(principal.role, permission)
        if not decision.allowed:
            raise _deny(repository, request, principal, permission, decision)
        if rate_limit:
            enforce_rate_limit(request, repository, principal, rate_limit)
        return principal

    return check


def require_case_permission(
    permission: Permission, rate_limit: str | None = None
) -> Callable[..., Principal]:
    """Require a permission on the case in the URL, decided by the role on that case.

    Non-members and nonexistent cases get the same denial, so case IDs can't be probed.
    With rate_limit, also count the request against that action's per-user budget.
    """

    def check(
        case_id: UUID, request: Request, principal: PrincipalDep, repository: RepositoryDep
    ) -> Principal:
        case_role = repository.get_case_role(case_id, principal.user_id)
        decision = decide(effective_case_role(principal.role, case_role), permission)
        if not decision.allowed:
            raise _deny(
                repository,
                request,
                principal,
                permission,
                decision,
                target_type="case",
                target_id=str(case_id),
            )
        if rate_limit:
            enforce_rate_limit(
                request, repository, principal, rate_limit, target_type="case", target_id=str(case_id)
            )
        return principal

    return check
