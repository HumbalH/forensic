"""Login and logout rules. Knows nothing about HTTP status codes or cookies."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from starlette.requests import Request

from app.core.config import Settings
from app.core.errors import ApiError, ErrorCode
from app.repositories.base import Repository, UserRecord
from app.services import audit
from app.services.audit import client_ip
from security_engine.credentials import (
    burn_password_check,
    csrf_token_for,
    hash_session_token,
    new_session_token,
    verify_password,
)
from security_engine.rate_limit import FailureLimiter
from security_engine.redaction import fingerprint


@dataclass(frozen=True)
class LoginResult:
    user: UserRecord
    session_token: str
    csrf_token: str
    expires_at: datetime


def _invalid_credentials() -> ApiError:
    # Identical for unknown user, wrong password and disabled account.
    return ApiError(
        401, ErrorCode.AUTH_INVALID_CREDENTIALS, "The username or password is incorrect."
    )


def _check_credentials(
    user: UserRecord | None, password: str
) -> tuple[UserRecord | None, str]:
    """Return the user if the credentials are good, plus the rule that decided."""
    if user is None:
        burn_password_check(password)
        return None, "auth.unknown_user"
    if not verify_password(password, user.password_hash):
        return None, "auth.bad_password"
    # Checked after the password, so only someone who knows it learns the account is off.
    if not user.is_active:
        return None, "auth.account_disabled"
    return user, "auth.credentials_ok"


def login(
    repository: Repository,
    limiter: FailureLimiter,
    settings: Settings,
    request: Request,
    username: str,
    password: str,
    ip_limiter: FailureLimiter | None = None,
) -> LoginResult:
    # The submitted name is only ever stored as a fingerprint, because people
    # sometimes type their password into the username box.
    username_ref = {"username_fingerprint": fingerprint(username)}
    limit_key = f"{username}|{client_ip(request)}"
    ip_key = f"ip|{client_ip(request)}"

    limit = limiter.status(limit_key)
    if limit.allowed and ip_limiter is not None:
        limit = ip_limiter.status(ip_key)
    if not limit.allowed:
        audit.record(
            repository,
            request,
            action="auth.login",
            outcome="denied",
            rule="auth.rate_limited",
            details=username_ref,
        )
        raise ApiError(
            429,
            ErrorCode.RATE_LIMITED,
            "Too many attempts. Try again later.",
            headers={"Retry-After": str(limit.retry_after_seconds)},
        )

    candidate = repository.get_user_by_username(username)
    user, rule = _check_credentials(candidate, password)

    if user is None:
        limiter.record_failure(limit_key)
        if ip_limiter is not None:
            ip_limiter.record_failure(ip_key)
        audit.record(
            repository,
            request,
            action="auth.login",
            outcome="failure",
            actor_user_id=candidate.id if candidate else None,
            actor_role=candidate.role if candidate else None,
            rule=rule,
            details=username_ref,
        )
        raise _invalid_credentials()

    limiter.reset(limit_key)

    session_token = new_session_token()
    expires_at = datetime.now(UTC) + timedelta(minutes=settings.session_ttl_minutes)
    repository.create_session(user.id, hash_session_token(session_token), expires_at)
    repository.record_login(user.id)
    audit.record(
        repository,
        request,
        action="auth.login",
        outcome="success",
        actor_user_id=user.id,
        actor_role=user.role,
        rule=rule,
    )
    return LoginResult(
        user=user,
        session_token=session_token,
        csrf_token=csrf_token_for(session_token, settings.csrf_secret.get_secret_value().encode()),
        expires_at=expires_at,
    )
