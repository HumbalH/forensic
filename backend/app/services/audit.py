"""Writes audit events. Details always pass through redaction first."""

import ipaddress
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from starlette.requests import Request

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
