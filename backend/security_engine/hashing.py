"""SHA-256 hashing and verification of evidence."""

import re
from collections.abc import Iterable
from pathlib import Path
from typing import BinaryIO

from cryptography.hazmat.primitives import constant_time, hashes

from .results import CheckResult

READ_SIZE = 1024 * 1024
_SHA256_HEX = re.compile(r"[0-9a-f]{64}")


def sha256_bytes(data: bytes) -> str:
    return sha256_chunks([data])


def sha256_chunks(chunks: Iterable[bytes]) -> str:
    """Hash a sequence of chunks as if they were one continuous byte stream."""
    digest = hashes.Hash(hashes.SHA256())
    for chunk in chunks:
        digest.update(chunk)
    return digest.finalize().hex()


def sha256_stream(stream: BinaryIO) -> str:
    """Hash an open binary stream without loading it all into memory."""
    return sha256_chunks(iter(lambda: stream.read(READ_SIZE), b""))


def sha256_file(path: Path) -> str:
    with path.open("rb") as stream:
        return sha256_stream(stream)


def is_sha256_hex(value: str) -> bool:
    """True for exactly 64 lowercase hex characters, which is how hashes are stored."""
    return _SHA256_HEX.fullmatch(value) is not None


def digests_match(expected: str, actual: str) -> bool:
    return constant_time.bytes_eq(expected.encode("ascii"), actual.encode("ascii"))


def verify_digest(expected: str, actual: str) -> CheckResult:
    """Compare a recorded hash with a freshly computed one."""
    if not is_sha256_hex(expected) or not is_sha256_hex(actual):
        return CheckResult(False, "hash.malformed", "A hash is not a valid SHA-256 hex digest.")
    if not digests_match(expected, actual):
        return CheckResult(
            False,
            "hash.mismatch",
            f"The content hashes to {actual} but {expected} was recorded, "
            "so it was altered or replaced after intake.",
        )
    return CheckResult(True, "hash.match", f"The content matches the recorded hash {expected}.")


def verify_file(path: Path, expected: str) -> CheckResult:
    """Re-hash a stored file and compare it with the recorded hash."""
    try:
        actual = sha256_file(path)
    except FileNotFoundError:
        return CheckResult(False, "hash.file_missing", "The stored evidence file is missing.")
    return verify_digest(expected, actual)
