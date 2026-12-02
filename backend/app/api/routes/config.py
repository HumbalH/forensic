"""Admin-editable intake policy: upload size limit and allowed file types.

Each change is stored as a new version (never an update) and audited with the
old and new values, so any intake decision can be traced to the rules in force.
"""

from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.api.deps import Principal, RepositoryDep, require_permission
from app.api.routes.evidence import current_upload_policy
from app.core.errors import ApiError, ErrorCode, conflict
from app.repositories.base import ConcurrentModification, PolicyConfigRecord
from app.services import audit
from security_engine.file_validation import KNOWN_TYPES, validate_policy_change
from security_engine.policy import Permission as P
from security_engine.text_validation import validate_free_text

router = APIRouter(prefix="/admin/config", tags=["config"])

ConfigAdmin = Annotated[Principal, Depends(require_permission(P.CONFIG_MANAGE))]
ConfigChanger = Annotated[
    Principal, Depends(require_permission(P.CONFIG_MANAGE, rate_limit="config.change"))
]
Extension = Annotated[str, StringConstraints(pattern=r"^\.[a-z0-9]{1,10}$")]


class PolicyOut(BaseModel):
    version: int
    max_upload_bytes: int
    allowed_extensions: list[str]
    known_extensions: list[str]
    reason: str | None
    changed_by: str | None
    changed_at: datetime | None


class PolicyVersionOut(BaseModel):
    version: int
    max_upload_bytes: int
    allowed_extensions: list[str]
    reason: str
    changed_by: str | None
    changed_at: datetime


class PolicyUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_upload_bytes: Annotated[int, Field(ge=1, le=2**31)]
    allowed_extensions: Annotated[list[Extension], Field(min_length=1, max_length=32)]
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=500)]
    # The version the admin was looking at. A stale one means someone else saved first.
    expected_version: Annotated[int, Field(ge=0)]


def _out(repository: RepositoryDep, record: PolicyConfigRecord | None) -> PolicyOut:
    policy = current_upload_policy(repository) if record is None else None
    return PolicyOut(
        version=record.version if record else 0,
        max_upload_bytes=record.max_upload_bytes if record else policy.max_size_bytes,
        allowed_extensions=list(record.allowed_extensions if record else policy.allowed_types),
        known_extensions=sorted(KNOWN_TYPES),
        reason=record.reason if record else None,
        changed_by=record.changed_by_username if record else None,
        changed_at=record.changed_at if record else None,
    )


@router.get("")
def get_config(principal: ConfigAdmin, repository: RepositoryDep) -> PolicyOut:
    return _out(repository, repository.get_policy_config())


@router.get("/history")
def config_history(principal: ConfigAdmin, repository: RepositoryDep) -> list[PolicyVersionOut]:
    return [
        PolicyVersionOut(
            version=r.version,
            max_upload_bytes=r.max_upload_bytes,
            allowed_extensions=list(r.allowed_extensions),
            reason=r.reason,
            changed_by=r.changed_by_username,
            changed_at=r.changed_at,
        )
        for r in repository.list_policy_config()
    ]


@router.put("")
def update_config(
    body: PolicyUpdateRequest,
    request: Request,
    principal: ConfigChanger,
    repository: RepositoryDep,
) -> PolicyOut:
    before = _out(repository, repository.get_policy_config())
    extensions = [e.lower() for e in body.allowed_extensions]

    check = validate_free_text(body.reason, "reason", min_length=3, max_length=500)
    if check.ok:
        check = validate_policy_change(body.max_upload_bytes, extensions)
    if not check.ok:
        audit.record(
            repository,
            request,
            action="config.change",
            outcome="denied",
            actor_user_id=principal.user_id,
            actor_role=principal.role,
            target_type="policy_config",
            rule=check.rule,
            details={"reason": check.reason},
        )
        raise ApiError(422, ErrorCode.VALIDATION_FAILED, check.reason)

    try:
        record = repository.append_policy_config(
            max_upload_bytes=body.max_upload_bytes,
            allowed_extensions=tuple(extensions),
            reason=body.reason,
            changed_by=principal.user_id,
            expected_version=body.expected_version,
        )
    except ConcurrentModification:
        raise audit.reject(
            repository, request, principal,
            action="config.change", rule="config.stale_version",
            message="The configuration was changed by someone else. Reload it and try again.",
            status=409, code=ErrorCode.CONFLICT, target_type="policy_config",
            details={"expected_version": body.expected_version},
        ) from None

    audit.record(
        repository,
        request,
        action="config.change",
        outcome="success",
        actor_user_id=principal.user_id,
        actor_role=principal.role,
        target_type="policy_config",
        target_id=str(record.version),
        rule=check.rule,
        details={
            "from_version": before.version,
            "to_version": record.version,
            "before": {
                "max_upload_bytes": before.max_upload_bytes,
                "allowed_extensions": before.allowed_extensions,
            },
            "after": {
                "max_upload_bytes": record.max_upload_bytes,
                "allowed_extensions": list(record.allowed_extensions),
            },
            "change_reason": body.reason,
        },
    )
    return _out(repository, record)

