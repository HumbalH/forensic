"""Cryptographic sealing and hash chain for case/evidence notes (FR-5)."""

from collections.abc import Iterable, Mapping
from datetime import datetime
from typing import Any

from .canonical import canonical_json, canonical_timestamp
from .hashing import digests_match, sha256_bytes
from .results import CheckResult

_NOTE_HASHED_FIELDS = (
    "evidence_id",
    "sequence_no",
    "author_id",
    "content",
    "note_sha256",
    "created_at",
)


def compute_note_seal_hash(note: Mapping[str, Any], previous_hash: str | None) -> str:
    """Hash the note fields with its content digest and previous note seal."""
    payload: dict[str, Any] = {
        name: str(note[name]) if name.endswith("_id") else note[name]
        for name in _NOTE_HASHED_FIELDS
    }
    created_at = payload["created_at"]
    if isinstance(created_at, datetime):
        payload["created_at"] = canonical_timestamp(created_at)
    payload["previous_hash"] = previous_hash
    return sha256_bytes(canonical_json(payload))


def verify_notes_chain(notes: Iterable[Mapping[str, Any]]) -> tuple[CheckResult, int]:
    """Walk notes in sequence order and verify cryptographic seals."""
    previous_hash: str | None = None
    checked = 0

    for note in notes:
        checked += 1
        sequence = note["sequence_no"]
        if note["previous_hash"] != previous_hash:
            return (
                CheckResult(
                    False,
                    "note.chain_broken",
                    f"Note {sequence} does not link to the previous note seal.",
                ),
                checked,
            )
        # Verify content hash first
        expected_content_hash = sha256_bytes(note["content"].encode("utf-8"))
        if not digests_match(expected_content_hash, note["note_sha256"]):
            return (
                CheckResult(
                    False,
                    "note.content_tampered",
                    f"Note {sequence} content does not match its recorded SHA-256.",
                ),
                checked,
            )
        # Verify seal hash
        computed_seal = compute_note_seal_hash(note, previous_hash)
        if not digests_match(computed_seal, note["seal_hash"]):
            return (
                CheckResult(
                    False,
                    "note.seal_invalid",
                    f"Note {sequence} seal hash does not match computed value.",
                ),
                checked,
            )
        previous_hash = note["seal_hash"]

    return (
        CheckResult(True, "notes.intact", f"All {checked} sealed notes are intact."),
        checked,
    )

