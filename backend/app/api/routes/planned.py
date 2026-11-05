"""Routes for the features still to build (FR-2 to FR-5, FR-7).

The role checks are already real, so the access rules can be tested now: the wrong
user gets 401 or 403, and the right user gets 501 until the feature exists. Replace
each body as its feature is built, keeping the dependency.
"""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Path

from app.api.deps import require_case_permission, require_permission
from app.core.errors import not_implemented
from security_engine.policy import Permission as P

router = APIRouter(tags=["planned"])


def _case(permission: P) -> list:
    return [Depends(require_case_permission(permission))]


def _system(permission: P) -> list:
    return [Depends(require_permission(permission))]


ChunkIndex = Annotated[int, Path(ge=0, le=1_000_000)]


@router.post("/admin/users", dependencies=_system(P.USER_MANAGE), status_code=501)
def create_user() -> None:
    raise not_implemented()


@router.post("/cases", dependencies=_system(P.CASE_CREATE), status_code=501)
def create_case() -> None:
    raise not_implemented()


@router.get("/cases/{case_id}", dependencies=_case(P.CASE_READ), status_code=501)
def get_case(case_id: UUID) -> None:
    raise not_implemented()


@router.get("/cases/{case_id}/evidence", dependencies=_case(P.EVIDENCE_READ), status_code=501)
def list_evidence(case_id: UUID) -> None:
    raise not_implemented()


@router.post("/cases/{case_id}/evidence", dependencies=_case(P.EVIDENCE_UPLOAD), status_code=501)
def start_upload(case_id: UUID) -> None:
    raise not_implemented()


@router.put(
    "/cases/{case_id}/evidence/{evidence_id}/chunks/{chunk_index}",
    dependencies=_case(P.EVIDENCE_UPLOAD),
    status_code=501,
)
def upload_chunk(case_id: UUID, evidence_id: UUID, chunk_index: ChunkIndex) -> None:
    raise not_implemented()


@router.post(
    "/cases/{case_id}/evidence/{evidence_id}/finalize",
    dependencies=_case(P.EVIDENCE_UPLOAD),
    status_code=501,
)
def finalize_upload(case_id: UUID, evidence_id: UUID) -> None:
    raise not_implemented()


@router.post(
    "/cases/{case_id}/evidence/{evidence_id}/verify",
    dependencies=_case(P.EVIDENCE_VERIFY),
    status_code=501,
)
def verify_evidence(case_id: UUID, evidence_id: UUID) -> None:
    raise not_implemented()


@router.get(
    "/cases/{case_id}/evidence/{evidence_id}/custody",
    dependencies=_case(P.CUSTODY_READ),
    status_code=501,
)
def list_custody(case_id: UUID, evidence_id: UUID) -> None:
    raise not_implemented()


@router.post(
    "/cases/{case_id}/evidence/{evidence_id}/custody",
    dependencies=_case(P.CUSTODY_TRANSFER),
    status_code=501,
)
def transfer_custody(case_id: UUID, evidence_id: UUID) -> None:
    raise not_implemented()


@router.get(
    "/cases/{case_id}/evidence/{evidence_id}/notes",
    dependencies=_case(P.NOTE_READ),
    status_code=501,
)
def list_notes(case_id: UUID, evidence_id: UUID) -> None:
    raise not_implemented()


@router.post(
    "/cases/{case_id}/evidence/{evidence_id}/notes",
    dependencies=_case(P.NOTE_SEAL),
    status_code=501,
)
def seal_note(case_id: UUID, evidence_id: UUID) -> None:
    raise not_implemented()


@router.get("/cases/{case_id}/report", dependencies=_case(P.REPORT_EXPORT), status_code=501)
def export_report(case_id: UUID) -> None:
    raise not_implemented()
