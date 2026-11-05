import hashlib
import io

import pytest

from security_engine.hashing import (
    is_sha256_hex,
    sha256_bytes,
    sha256_chunks,
    sha256_file,
    sha256_stream,
    verify_digest,
    verify_file,
)
from security_engine.manifest import (
    ChunkRecord,
    build_manifest,
    check_chunks_complete,
    verify_manifest,
)

DATA = b"forensic evidence" * 1000
DATA_HASH = hashlib.sha256(DATA).hexdigest()


def test_known_sha256_vector():
    assert sha256_bytes(b"abc") == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )


def test_all_hash_entry_points_agree():
    chunks = [DATA[:100], DATA[100:5000], DATA[5000:]]
    assert sha256_chunks(chunks) == DATA_HASH
    assert sha256_stream(io.BytesIO(DATA)) == DATA_HASH


def test_verify_file_passes_on_untouched_file(tmp_path):
    path = tmp_path / "evidence.bin"
    path.write_bytes(DATA)
    result = verify_file(path, DATA_HASH)
    assert result.ok and result.rule == "hash.match"


def test_verify_file_detects_a_single_changed_byte(tmp_path):
    path = tmp_path / "evidence.bin"
    path.write_bytes(DATA[:-1] + b"X")
    result = verify_file(path, DATA_HASH)
    assert not result.ok
    assert result.rule == "hash.mismatch"
    assert sha256_file(path) in result.reason and DATA_HASH in result.reason


def test_verify_file_reports_a_missing_file(tmp_path):
    result = verify_file(tmp_path / "gone.bin", DATA_HASH)
    assert not result.ok and result.rule == "hash.file_missing"


@pytest.mark.parametrize("bad", ["", "abc", "Z" * 64, DATA_HASH.upper(), DATA_HASH + "\n"])
def test_malformed_hashes_are_rejected(bad):
    assert not is_sha256_hex(bad)
    assert verify_digest(bad, DATA_HASH).rule == "hash.malformed"


def _chunks(*indexes):
    return [ChunkRecord(index, 10, sha256_bytes(str(index).encode())) for index in indexes]


def test_complete_chunks_in_any_order_pass():
    assert check_chunks_complete(_chunks(2, 0, 1), 3).ok


@pytest.mark.parametrize(
    ("indexes", "rule"),
    [
        ((0, 2), "chunks.missing"),
        ((), "chunks.missing"),
        ((0, 1, 1), "chunks.unexpected"),
        ((0, 1, 2), "chunks.unexpected"),
    ],
)
def test_incomplete_chunks_are_explained(indexes, rule):
    total = 2 if rule == "chunks.unexpected" else 3
    result = check_chunks_complete(_chunks(*indexes), total)
    assert not result.ok and result.rule == rule


def _manifest():
    return build_manifest(
        evidence_id="e1",
        original_filename="disk.png",
        media_type="image/png",
        file_sha256=DATA_HASH,
        chunks=_chunks(1, 0),
    )


def test_manifest_is_reproducible_and_ordered():
    manifest, digest = _manifest()
    assert digest == _manifest()[1]
    assert [chunk["index"] for chunk in manifest["chunks"]] == [0, 1]
    assert manifest["size_bytes"] == 20
    assert verify_manifest(manifest, digest).ok


def test_edited_manifest_is_detected():
    manifest, digest = _manifest()
    manifest["file_sha256"] = "0" * 64
    result = verify_manifest(manifest, digest)
    assert not result.ok and result.rule == "manifest.tampered"


def test_manifest_refuses_a_bad_file_hash():
    with pytest.raises(ValueError):
        build_manifest(
            evidence_id="e1",
            original_filename="a.png",
            media_type="image/png",
            file_sha256="nope",
            chunks=[],
        )
