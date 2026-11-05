import pytest

from security_engine.file_validation import (
    UploadPolicy,
    validate_content,
    validate_filename,
    validate_metadata,
)

POLICY = UploadPolicy(max_size_bytes=1000)


@pytest.mark.parametrize(
    "name", ["report.pdf", "disk image (1).png", "capture.v2.pcapng", "événement.txt"]
)
def test_normal_names_pass(name):
    assert validate_filename(name).ok


@pytest.mark.parametrize(
    ("name", "rule"),
    [
        ("", "file.name_length"),
        ("a" * 256 + ".txt", "file.name_length"),
        ("../../etc/passwd", "file.name_path"),
        ("..\\..\\windows\\system32", "file.name_path"),
        ("/etc/passwd", "file.name_path"),
        ("..", "file.name_path"),
        ("evil\x00.png", "file.name_characters"),
        ("line\nbreak.txt", "file.name_characters"),
        ("invoice‮gnp.exe", "file.name_characters"),
    ],
)
def test_dangerous_names_are_rejected_with_the_right_rule(name, rule):
    result = validate_filename(name)
    assert not result.ok and result.rule == rule


def test_accepted_upload_metadata():
    assert validate_metadata("a.PDF", "application/pdf", 1000, POLICY).ok


@pytest.mark.parametrize(
    ("name", "media_type", "size", "rule"),
    [
        ("tool.exe", "application/octet-stream", 10, "file.type_not_allowed"),
        ("noextension", "text/plain", 10, "file.type_not_allowed"),
        ("a.png.exe", "image/png", 10, "file.type_not_allowed"),
        ("a.png", "application/pdf", 10, "file.type_mismatch"),
        ("a.txt", "text/plain", 0, "file.empty"),
        ("a.txt", "text/plain", -5, "file.empty"),
        ("a.txt", "text/plain", 1001, "file.too_large"),
    ],
)
def test_rejected_upload_metadata(name, media_type, size, rule):
    result = validate_metadata(name, media_type, size, POLICY)
    assert not result.ok and result.rule == rule


@pytest.mark.parametrize(
    ("media_type", "head"),
    [
        ("application/pdf", b"%PDF-1.7\n"),
        ("image/png", b"\x89PNG\r\n\x1a\nrest"),
        ("image/jpeg", b"\xff\xd8\xff\xe0"),
        ("application/zip", b"PK\x03\x04"),
        ("application/vnd.tcpdump.pcap", b"\xd4\xc3\xb2\xa1"),
        ("application/vnd.tcpdump.pcap", b"\x0a\x0d\x0d\x0a"),
        ("text/plain", "héllo\n".encode()),
    ],
)
def test_matching_content_passes(media_type, head):
    assert validate_content(media_type, head).ok


def test_text_cut_off_inside_a_multibyte_character_still_passes():
    assert validate_content("text/plain", "é".encode()[:1]).ok


@pytest.mark.parametrize(
    ("media_type", "head", "rule"),
    [
        ("image/png", b"MZ\x90\x00 this is an exe", "file.signature_mismatch"),
        ("application/pdf", b"", "file.signature_mismatch"),
        ("text/plain", b"abc\x00def", "file.binary_as_text"),
        ("text/plain", b"\xff\xfe\xfa", "file.binary_as_text"),
        ("application/x-msdownload", b"MZ", "file.type_not_allowed"),
    ],
)
def test_mismatched_content_is_rejected(media_type, head, rule):
    result = validate_content(media_type, head)
    assert not result.ok and result.rule == rule
