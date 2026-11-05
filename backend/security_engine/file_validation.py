"""Server-side checks on an upload's name, declared type, size and actual content."""

import codecs
import unicodedata
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from .results import CheckResult

MAX_FILENAME_LENGTH = 255

# Signatures for each binary type. A file must start with one of these.
_SIGNATURES: dict[str, tuple[bytes, ...]] = {
    "application/pdf": (b"%PDF-",),
    "image/png": (b"\x89PNG\r\n\x1a\n",),
    "image/jpeg": (b"\xff\xd8\xff",),
    "application/zip": (b"PK\x03\x04",),
    "application/vnd.tcpdump.pcap": (
        b"\xa1\xb2\xc3\xd4",  # big-endian
        b"\xd4\xc3\xb2\xa1",  # little-endian
        b"\xa1\xb2\x3c\x4d",  # big-endian, nanosecond
        b"\x4d\x3c\xb2\xa1",  # little-endian, nanosecond
        b"\x0a\x0d\x0d\x0a",  # pcapng
    ),
}
_TEXT_TYPES = frozenset({"text/plain"})


@dataclass(frozen=True)
class UploadPolicy:
    """What may be uploaded. The extension must map to the declared media type."""

    max_size_bytes: int = 2 * 1024 * 1024 * 1024
    allowed_types: dict[str, str] = field(
        default_factory=lambda: {
            ".pdf": "application/pdf",
            ".png": "image/png",
            ".jpg": "image/jpeg",
            ".jpeg": "image/jpeg",
            ".zip": "application/zip",
            ".pcap": "application/vnd.tcpdump.pcap",
            ".pcapng": "application/vnd.tcpdump.pcap",
            ".txt": "text/plain",
            ".log": "text/plain",
        }
    )


def validate_filename(filename: str) -> CheckResult:
    """Refuse anything that is not one plain file name.

    Stored files are named by a server-generated key, so this name is display
    only, but it still reaches reports and download headers.
    """
    if not filename or len(filename) > MAX_FILENAME_LENGTH:
        return CheckResult(
            False,
            "file.name_length",
            f"The file name must be 1 to {MAX_FILENAME_LENGTH} characters long.",
        )
    if "/" in filename or "\\" in filename or filename in {".", ".."}:
        return CheckResult(False, "file.name_path", "The file name must not contain a path.")
    # Category C covers control and invisible format characters, such as the
    # right-to-left override used to disguise an extension.
    if any(unicodedata.category(char).startswith("C") for char in filename):
        return CheckResult(
            False, "file.name_characters", "The file name contains control or hidden characters."
        )
    return CheckResult(True, "file.name_ok", "The file name is valid.")


def validate_metadata(
    filename: str, media_type: str, size_bytes: int, policy: UploadPolicy
) -> CheckResult:
    """Validate what the client declares about a file, before accepting any bytes."""
    name_check = validate_filename(filename)
    if not name_check.ok:
        return name_check

    extension = PurePosixPath(filename).suffix.lower()
    expected_type = policy.allowed_types.get(extension)
    if expected_type is None:
        return CheckResult(
            False, "file.type_not_allowed", f"Files of type '{extension}' are not accepted."
        )
    if media_type != expected_type:
        return CheckResult(
            False,
            "file.type_mismatch",
            f"A '{extension}' file must be declared as {expected_type}, not {media_type}.",
        )
    if size_bytes <= 0:
        return CheckResult(False, "file.empty", "The file is empty.")
    if size_bytes > policy.max_size_bytes:
        return CheckResult(
            False,
            "file.too_large",
            f"The file is larger than the {policy.max_size_bytes} byte limit.",
        )
    return CheckResult(True, "file.metadata_ok", "The file name, type and size are acceptable.")


def validate_content(media_type: str, head: bytes) -> CheckResult:
    """Check that the first bytes of a file really are the declared type."""
    if media_type in _TEXT_TYPES:
        return _validate_text(head)

    signatures = _SIGNATURES.get(media_type)
    if signatures is None:
        return CheckResult(
            False, "file.type_not_allowed", f"No content check exists for {media_type}."
        )
    if not head.startswith(signatures):
        return CheckResult(
            False,
            "file.signature_mismatch",
            f"The content does not start with a {media_type} signature, "
            "so the declared type is wrong or the file is corrupt.",
        )
    return CheckResult(True, "file.signature_ok", f"The content has a {media_type} signature.")


def _validate_text(head: bytes) -> CheckResult:
    if b"\x00" in head:
        return CheckResult(
            False, "file.binary_as_text", "The file was declared as text but contains NUL bytes."
        )
    try:
        # final=False: `head` may stop in the middle of a multi-byte character.
        codecs.getincrementaldecoder("utf-8")().decode(head, final=False)
    except UnicodeDecodeError:
        return CheckResult(
            False, "file.binary_as_text", "The file was declared as text but is not UTF-8."
        )
    return CheckResult(True, "file.text_ok", "The content is valid UTF-8 text.")
