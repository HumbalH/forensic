"""SHA-256 manifests: a self-hashed record of a file and each of its chunks."""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from . import ENGINE_VERSION
from .canonical import canonical_json
from .hashing import digests_match, is_sha256_hex, sha256_bytes
from .results import CheckResult

MANIFEST_SCHEMA_VERSION = 1


@dataclass(frozen=True)
class ChunkRecord:
    index: int
    size_bytes: int
    sha256: str


def check_chunks_complete(chunks: Sequence[ChunkRecord], total_chunks: int) -> CheckResult:
    """Confirm that chunks 0..total-1 are all present, exactly once."""
    received = sorted(chunk.index for chunk in chunks)
    expected = list(range(total_chunks))
    if received == expected:
        return CheckResult(True, "chunks.complete", f"All {total_chunks} chunks were received.")

    missing = sorted(set(expected) - set(received))
    if missing:
        return CheckResult(False, "chunks.missing", f"Missing chunk indexes: {missing[:20]}.")
    return CheckResult(
        False, "chunks.unexpected", "Duplicate or out-of-range chunk indexes were received."
    )


def build_manifest(
    *,
    evidence_id: str,
    original_filename: str,
    media_type: str,
    file_sha256: str,
    chunks: Sequence[ChunkRecord],
) -> tuple[dict[str, Any], str]:
    """Return the manifest and its own SHA-256."""
    if not is_sha256_hex(file_sha256):
        raise ValueError("file_sha256 is not a valid SHA-256 hex digest")

    ordered = sorted(chunks, key=lambda chunk: chunk.index)
    manifest = {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "engine_version": ENGINE_VERSION,
        "algorithm": "sha256",
        "evidence_id": evidence_id,
        "original_filename": original_filename,
        "media_type": media_type,
        "size_bytes": sum(chunk.size_bytes for chunk in ordered),
        "file_sha256": file_sha256,
        "chunks": [
            {"index": chunk.index, "size_bytes": chunk.size_bytes, "sha256": chunk.sha256}
            for chunk in ordered
        ],
    }
    return manifest, sha256_bytes(canonical_json(manifest))


def verify_manifest(manifest: dict[str, Any], recorded_sha256: str) -> CheckResult:
    """Detect a manifest that was edited after it was recorded."""
    if not digests_match(sha256_bytes(canonical_json(manifest)), recorded_sha256):
        return CheckResult(
            False, "manifest.tampered", "The manifest does not match its recorded hash."
        )
    return CheckResult(True, "manifest.intact", "The manifest matches its recorded hash.")


def verify_chunks(
    recorded: Sequence[ChunkRecord], recomputed: Sequence[ChunkRecord | None]
) -> CheckResult:
    """Compare each chunk as stored now against the hash recorded at upload.

    ``recomputed[i]`` is None when chunk i is no longer on disk. Naming the first
    chunk that differs explains *where* evidence was altered, not just that it was.
    """
    if len(recorded) != len(recomputed):
        return CheckResult(
            False, "chunks.count_changed", "The number of stored chunks no longer matches the manifest."
        )
    for before, now in zip(recorded, recomputed, strict=True):
        if now is None:
            return CheckResult(
                False, "evidence.chunk_missing", f"Chunk {before.index} is missing from storage."
            )
        if now.size_bytes != before.size_bytes:
            return CheckResult(
                False,
                "evidence.chunk_resized",
                f"Chunk {before.index} was {before.size_bytes} bytes at intake and is "
                f"{now.size_bytes} bytes now.",
            )
        if not digests_match(now.sha256, before.sha256):
            return CheckResult(
                False,
                "evidence.chunk_altered",
                f"Chunk {before.index} no longer matches its SHA-256 recorded at intake.",
            )
    return CheckResult(
        True, "chunks.intact", f"All {len(recorded)} chunks match their recorded hashes."
    )
