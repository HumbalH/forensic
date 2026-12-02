"""Sealed notes routes (FR-5)."""

from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.api.deps import (
    Principal,
    RepositoryDep,
    require_case_permission,
)
from app.api.routes.evidence import evidence_in_case
from app.services import audit
from security_engine.notes import verify_notes_chain
from security_engine.policy import Permission as P
from security_engine.text_validation import validate_free_text

router = APIRouter(tags=["notes"])


class NoteCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    content: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=10000)]


class SealedNoteOut(BaseModel):
    id: UUID
    evidence_id: UUID
    sequence_no: int
    author_id: UUID
    author_username: str
    content: str
    note_sha256: str
    previous_hash: str | None
    seal_hash: str
    created_at: datetime


class SealedNotesLogOut(BaseModel):
    chain_intact: bool
    chain_rule: str
    notes: list[SealedNoteOut]


@router.get("/cases/{case_id}/evidence/{evidence_id}/notes")
def list_notes(
    case_id: UUID,
    evidence_id: UUID,
    request: Request,
    principal: Annotated[Principal, Depends(require_case_permission(P.NOTE_READ))],
    repository: RepositoryDep,
) -> SealedNotesLogOut:
    evidence_in_case(repository, request, principal, case_id, evidence_id)

    notes = repository.list_sealed_notes(evidence_id)
    raw_dicts = [
        {
            "sequence_no": n.sequence_no,
            "evidence_id": n.evidence_id,
            "author_id": n.author_id,
            "content": n.content,
            "note_sha256": n.note_sha256,
            "previous_hash": n.previous_hash,
            "seal_hash": n.seal_hash,
            "created_at": n.created_at,
        }
        for n in notes
    ]
    check, _ = verify_notes_chain(raw_dicts)

    # Sealed notes may name suspects or victims, so every read is on record: who,
    # which item, how many notes and whether the chain held. Never the contents.
    audit.record(
        repository,
        request,
        action="note.read",
        outcome="success" if check.ok else "failure",
        actor_user_id=principal.user_id,
        actor_role=principal.role,
        target_type="evidence",
        target_id=str(evidence_id),
        rule=check.rule,
        details={"notes_returned": len(notes)},
    )

    return SealedNotesLogOut(
        chain_intact=check.ok,
        chain_rule=check.rule,
        notes=[
            SealedNoteOut(
                id=n.id,
                evidence_id=n.evidence_id,
                sequence_no=n.sequence_no,
                author_id=n.author_id,
                author_username=n.author_username,
                content=n.content,
                note_sha256=n.note_sha256,
                previous_hash=n.previous_hash,
                seal_hash=n.seal_hash,
                created_at=n.created_at,
            )
            for n in notes
        ],
    )


@router.post("/cases/{case_id}/evidence/{evidence_id}/notes", status_code=201)
def seal_note(
    case_id: UUID,
    evidence_id: UUID,
    body: NoteCreateRequest,
    request: Request,
    principal: Annotated[Principal, Depends(require_case_permission(P.NOTE_SEAL, rate_limit="note.seal"))],
    repository: RepositoryDep,
) -> SealedNoteOut:
    evidence_in_case(repository, request, principal, case_id, evidence_id)

    content_check = validate_free_text(
        body.content, "note", min_length=1, max_length=10000, multiline=True
    )
    if not content_check.ok:
        # The refused text is not logged: it may hold the same sensitive detail a
        # sealed note would, without the access control that sealed notes get.
        raise audit.reject(
            repository, request, principal,
            action="note.seal", rule=content_check.rule, message=content_check.reason,
            target_type="evidence", target_id=str(evidence_id),
            details={"length": len(body.content)},
        )

    note = repository.append_sealed_note(evidence_id, principal.user_id, body.content)

    audit.record(
        repository,
        request,
        action="note.sealed",
        outcome="success",
        actor_user_id=principal.user_id,
        actor_role=principal.role,
        target_type="evidence",
        target_id=str(evidence_id),
        rule=content_check.rule,
        details={
            "sequence_no": note.sequence_no,
            "note_sha256": note.note_sha256,
            "seal_hash": note.seal_hash,
        },
    )

    return SealedNoteOut(
        id=note.id,
        evidence_id=note.evidence_id,
        sequence_no=note.sequence_no,
        author_id=note.author_id,
        author_username=note.author_username,
        content=note.content,
        note_sha256=note.note_sha256,
        previous_hash=note.previous_hash,
        seal_hash=note.seal_hash,
        created_at=note.created_at,
    )

