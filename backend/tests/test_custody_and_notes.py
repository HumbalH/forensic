"""Unit tests for custody chain (FR-4) and sealed notes (FR-5)."""

from datetime import UTC, datetime
from uuid import uuid4

from security_engine.custody import compute_custody_event_hash, verify_custody_chain
from security_engine.hashing import sha256_bytes
from security_engine.notes import compute_note_seal_hash, verify_notes_chain


def test_custody_chain_verification():
    ev_id = uuid4()
    u1, u2, u3 = uuid4(), uuid4(), uuid4()
    file_hash = "a" * 64

    # Link 1: Intake
    e1 = {
        "sequence_no": 1,
        "evidence_id": ev_id,
        "event_type": "intake",
        "from_user_id": None,
        "to_user_id": u1,
        "reason": "Intake from seized hard drive",
        "evidence_sha256": file_hash,
        "occurred_at": datetime.now(UTC),
    }
    h1 = compute_custody_event_hash(e1, None)
    e1["event_hash"] = h1
    e1["previous_hash"] = None

    # Link 2: Transfer to analyst
    e2 = {
        "sequence_no": 2,
        "evidence_id": ev_id,
        "event_type": "transfer",
        "from_user_id": u1,
        "to_user_id": u2,
        "reason": "Transferred for imaging",
        "evidence_sha256": file_hash,
        "occurred_at": datetime.now(UTC),
    }
    h2 = compute_custody_event_hash(e2, h1)
    e2["event_hash"] = h2
    e2["previous_hash"] = h1

    # Verify intact chain
    result, count = verify_custody_chain([e1, e2])
    assert result.ok is True
    assert count == 2

    # Verify tampering detection
    e2_tampered = dict(e2, reason="Tampered reason!")
    result, count = verify_custody_chain([e1, e2_tampered])
    assert result.ok is False
    assert result.rule == "custody.event_altered"


def test_sealed_notes_verification():
    ev_id = uuid4()
    author = uuid4()

    content1 = "Initial forensic extraction completed."
    note1 = {
        "evidence_id": ev_id,
        "sequence_no": 1,
        "author_id": author,
        "content": content1,
        "note_sha256": sha256_bytes(content1.encode("utf-8")),
        "created_at": datetime.now(UTC),
    }
    s1 = compute_note_seal_hash(note1, None)
    note1["seal_hash"] = s1
    note1["previous_hash"] = None

    content2 = "Found deleted sqlite database in unallocated space."
    note2 = {
        "evidence_id": ev_id,
        "sequence_no": 2,
        "author_id": author,
        "content": content2,
        "note_sha256": sha256_bytes(content2.encode("utf-8")),
        "created_at": datetime.now(UTC),
    }
    s2 = compute_note_seal_hash(note2, s1)
    note2["seal_hash"] = s2
    note2["previous_hash"] = s1

    # Verify intact notes
    result, count = verify_notes_chain([note1, note2])
    assert result.ok is True
    assert count == 2

    # Verify note content tampering
    note2_tampered = dict(note2, content="Altered note content")
    result, count = verify_notes_chain([note1, note2_tampered])
    assert result.ok is False
    assert result.rule == "note.content_tampered"

