"""Unit tests for the security engine's transfer, policy, layout and chunk rules."""

import pytest

from security_engine.custody import validate_transfer
from security_engine.file_validation import (
    KNOWN_TYPES,
    UploadPolicy,
    validate_chunk_layout,
    validate_metadata,
    validate_policy_change,
)
from security_engine.hashing import sha256_bytes
from security_engine.manifest import ChunkRecord, verify_chunks

A, B = "user-a", "user-b"


def _transfer(**overrides):
    values = {
        "evidence_status": "sealed",
        "current_custodian_id": A,
        "requester_id": A,
        "recipient_id": B,
        "recipient_active": True,
        "recipient_case_role": "analyst",
    }
    return validate_transfer(**{**values, **overrides})


def test_valid_transfer_is_allowed():
    result = _transfer()
    assert result.ok and result.rule == "custody.transfer_allowed"


@pytest.mark.parametrize(
    ("overrides", "rule"),
    [
        ({"evidence_status": "uploading"}, "custody.not_sealed"),
        ({"evidence_status": "rejected"}, "custody.not_sealed"),
        ({"requester_id": B}, "custody.not_custodian"),
        ({"recipient_id": A}, "custody.self_transfer"),
        ({"recipient_active": None}, "custody.recipient_unavailable"),
        ({"recipient_active": False}, "custody.recipient_unavailable"),
        ({"recipient_case_role": "viewer"}, "custody.recipient_not_custodian"),
        ({"recipient_case_role": None}, "custody.recipient_not_custodian"),
    ],
)
def test_invalid_transfers_name_their_rule(overrides, rule):
    result = _transfer(**overrides)
    assert not result.ok
    assert result.rule == rule
    assert result.reason


def test_policy_change_rules():
    assert validate_policy_change(4096, [".pdf", ".log"]).ok
    assert validate_policy_change(10, [".pdf"]).rule == "config.size_out_of_range"
    assert validate_policy_change(2**32, [".pdf"]).rule == "config.size_out_of_range"
    assert validate_policy_change(4096, []).rule == "config.no_types"
    assert validate_policy_change(4096, [".exe"]).rule == "config.unknown_type"
    assert validate_policy_change(4096, [".pdf", ".pdf"]).rule == "config.duplicate_type"


def test_policy_from_config_narrows_types_and_carries_version():
    policy = UploadPolicy.from_config(3, 2048, (".pdf",))
    assert policy.version == 3
    assert policy.allowed_types == {".pdf": KNOWN_TYPES[".pdf"]}
    assert validate_metadata("a.pdf", "application/pdf", 2048, policy).ok
    assert validate_metadata("a.pdf", "application/pdf", 2049, policy).rule == "file.too_large"
    assert validate_metadata("a.png", "image/png", 10, policy).rule == "file.type_not_allowed"


@pytest.mark.parametrize(
    ("size", "chunk", "total", "rule"),
    [
        (1000, 100, 10, "upload.layout_ok"),
        (1001, 100, 11, "upload.layout_ok"),
        (1000, 100, 9, "upload.chunk_count_mismatch"),
        (1000, 100, 11, "upload.chunk_count_mismatch"),
        (1000, 5000, 1, "upload.chunk_too_large"),
    ],
)
def test_chunk_layout(size, chunk, total, rule):
    assert validate_chunk_layout(size, chunk, total, max_chunk_bytes=4096).rule == rule


def _chunks(*payloads):
    return [ChunkRecord(i, len(p), sha256_bytes(p)) for i, p in enumerate(payloads)]


def test_verify_chunks_names_the_first_difference():
    recorded = _chunks(b"one", b"two", b"three")
    assert verify_chunks(recorded, _chunks(b"one", b"two", b"three")).ok

    altered = verify_chunks(recorded, _chunks(b"one", b"twX", b"three"))
    assert altered.rule == "evidence.chunk_altered" and "Chunk 1" in altered.reason

    resized = verify_chunks(recorded, _chunks(b"one", b"two", b"three!"))
    assert resized.rule == "evidence.chunk_resized" and "Chunk 2" in resized.reason

    missing = verify_chunks(recorded, [*_chunks(b"one"), None, *_chunks(b"three")[:0], None])
    assert missing.rule == "evidence.chunk_missing"

    assert verify_chunks(recorded, _chunks(b"one")).rule == "chunks.count_changed"
