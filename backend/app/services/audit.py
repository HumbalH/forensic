"""Writes audit events. Details always pass through redaction first."""

import ipaddress
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from starlette.requests import Request

from app.core.errors import ApiError, ErrorCode
from app.core.http import request_id_of
from app.repositories.base import AuditEvent, Repository
from security_engine.policy import PolicyDecision
from security_engine.redaction import redact


def client_ip(request: Request) -> str | None:
    """The peer address, if valid. X-Forwarded-For is client-controlled, so it is ignored."""
    host = request.client.host if request.client else None
    if host is None:
        return None
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return None


def record(
    repository: Repository,
    request: Request,
    *,
    action: str,
    outcome: str,
    actor_user_id: object | None = None,
    actor_role: str | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    rule: str | None = None,
    decision: PolicyDecision | None = None,
    details: Mapping[str, Any] | None = None,
) -> None:
    """Add an audit entry. Errors propagate, so an action that cannot be recorded fails."""
    repository.append_audit(
        AuditEvent(
            occurred_at=datetime.now(UTC),
            action=action,
            outcome=outcome,
            actor_user_id=str(actor_user_id) if actor_user_id else None,
            actor_role=actor_role,
            target_type=target_type,
            target_id=target_id,
            request_id=request_id_of(request),
            source_ip=client_ip(request),
            rule=decision.rule if decision else rule,
            policy_version=decision.policy_version if decision else None,
            details=redact(details or {}),
        )
    )


def reject(
    repository: Repository,
    request: Request,
    principal: Any,
    *,
    action: str,
    rule: str,
    message: str,
    status: int = 422,
    code: str | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    details: Mapping[str, Any] | None = None,
) -> ApiError:
    """Record a refused request as a `denied` entry and return the error to raise.

    One call site per refusal keeps the user-facing message and the audit rule
    together, so no rejection can reach the user without also reaching the log.
    `principal` is the signed-in user, or None for anonymous requests.
    """
    record(
        repository,
        request,
        action=action,
        outcome="denied",
        actor_user_id=getattr(principal, "user_id", None),
        actor_role=getattr(principal, "role", None),
        target_type=target_type,
        target_id=target_id,
        rule=rule,
        details=details,
    )
    return ApiError(status, code or ErrorCode.VALIDATION_FAILED, message)
