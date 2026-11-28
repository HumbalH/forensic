"""End-to-end API workflow on the in-memory repository: intake to report.

Each test names the evaluation case (T1-T6, T-final) it backs where there is one.
"""

from uuid import UUID

import pytest

from app.api.routes import evidence as evidence_routes
from tests.conftest import CASE_ID

PCAP = b"\xd4\xc3\xb2\xa1" + bytes(range(256)) * 4  # little-endian pcap signature
BASE = f"/api/v1/cases/{CASE_ID}/evidence"


@pytest.fixture(autouse=True)
def storage(tmp_path, monkeypatch):
    monkeypatch.setattr(evidence_routes, "STORAGE_DIR", tmp_path)
    return tmp_path


@pytest.fixture
def analyst2_member(repository):
    analyst2 = repository.get_user_by_username("analyst2")
    repository.case_roles[(CASE_ID, analyst2.id)] = "analyst"
    return analyst2


def _start(client, data=PCAP, chunk=512, name="capture.pcap", media="application/vnd.tcpdump.pcap"):
    total = -(-len(data) // chunk)
    response = client.post(
        BASE,
        json={
            "original_filename": name,
            "media_type": media,
            "declared_size_bytes": len(data),
            "chunk_size_bytes": chunk,
            "total_chunks": total,
        },
    )
    return response


def _upload(client, data=PCAP, chunk=512, **kwargs):
    response = _start(client, data, chunk, **kwargs)
    assert response.status_code == 201, response.text
    evidence_id = response.json()["id"]
    for index in range(0, len(data), chunk):
        r = client.put(
            f"{BASE}/{evidence_id}/chunks/{index // chunk}",
            content=data[index : index + chunk],
            headers={"Content-Type": "application/octet-stream"},
        )
        assert r.status_code == 200, r.text
    return evidence_id


def _seal(client, **kwargs):
    evidence_id = _upload(client, **kwargs)
    response = client.post(f"{BASE}/{evidence_id}/finalize")
    assert response.status_code == 200, response.text
    return evidence_id, response.json()


def _actions(repository, action):
    return [e for e in repository.audit if e["action"] == action]


# --- FR-2 / FR-3: chunked upload and manifest -------------------------------------------


def test_intake_seals_with_manifest_and_intake_custody(login, repository):
    client = login("analyst1")
    evidence_id, sealed = _seal(client)

    assert sealed["status"] == "sealed"
    assert sealed["total_size_bytes"] == len(PCAP)
    import hashlib

    assert sealed["file_sha256"] == hashlib.sha256(PCAP).hexdigest()
    assert UUID(evidence_id) in repository.manifests
    custody = repository.custody[UUID(evidence_id)]
    assert [e.event_type for e in custody] == ["intake"]


def test_chunk_layout_that_cannot_add_up_is_rejected(login):
    client = login("analyst1")
    response = client.post(
        BASE,
        json={
            "original_filename": "a.pcap",
            "media_type": "application/vnd.tcpdump.pcap",
            "declared_size_bytes": 1000,
            "chunk_size_bytes": 100,
            "total_chunks": 3,
        },
    )
    assert response.status_code == 422
    assert "10 chunks" in response.json()["error"]["message"]


def test_wrong_signature_rejects_and_explains(login, repository):
    client = login("analyst1")
    evidence_id = _start(client, data=b"not a pcap" * 10, chunk=100).json()["id"]
    response = client.put(f"{BASE}/{evidence_id}/chunks/0", content=b"not a pcap" * 10)
    assert response.status_code == 422
    assert repository.evidence[UUID(evidence_id)].rejection_rule == "file.signature_mismatch"
    assert _actions(repository, "evidence.signature_mismatch")


def test_finalize_with_fewer_bytes_than_declared_is_rejected(login, repository):
    client = login("analyst1")
    evidence_id = _start(client, data=PCAP, chunk=len(PCAP)).json()["id"]
    client.put(f"{BASE}/{evidence_id}/chunks/0", content=PCAP[:-10])
    response = client.post(f"{BASE}/{evidence_id}/finalize")
    assert response.status_code == 422
    assert repository.evidence[UUID(evidence_id)].rejection_rule == "evidence.size_mismatch"


# --- T-final: repeated submission ----------------------------------------------------------


def test_resending_the_same_chunk_is_harmless(login):
    client = login("analyst1")
    evidence_id = _start(client).json()["id"]
    first = client.put(f"{BASE}/{evidence_id}/chunks/0", content=PCAP[:512])
    again = client.put(f"{BASE}/{evidence_id}/chunks/0", content=PCAP[:512])
    assert first.status_code == again.status_code == 200
    assert again.json()["replayed"] is True
    assert again.json()["sha256"] == first.json()["sha256"]


def test_a_recorded_chunk_cannot_be_replaced(login, repository, storage):
    client = login("analyst1")
    evidence_id = _start(client).json()["id"]
    client.put(f"{BASE}/{evidence_id}/chunks/0", content=PCAP[:512])
    response = client.put(f"{BASE}/{evidence_id}/chunks/0", content=b"\xd4\xc3\xb2\xa1" + b"X" * 508)
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "CONFLICT"
    # The original bytes are still what is on disk.
    key = repository.evidence[UUID(evidence_id)].storage_key
    assert (storage / key / "0.chunk").read_bytes() == PCAP[:512]
    assert _actions(repository, "evidence.chunk_conflict")


def test_second_finalize_is_a_conflict_not_a_second_seal(login, repository):
    client = login("analyst1")
    evidence_id, _ = _seal(client)
    response = client.post(f"{BASE}/{evidence_id}/finalize")
    assert response.status_code == 409
    assert len(repository.custody[UUID(evidence_id)]) == 1


# --- T5 / T1: hash verification and altered file ------------------------------------------


def test_verify_untouched_evidence_passes_all_checks(login):
    client = login("analyst1")
    evidence_id, _ = _seal(client)
    result = client.post(f"{BASE}/{evidence_id}/verify").json()
    assert result["ok"] is True
    assert result["rule"] == "evidence.hash_intact"
    assert {c["rule"] for c in result["checks"]} == {
        "evidence.hash_intact",
        "chunks.intact",
        "manifest.intact",
    }
    assert result["duration_ms"] >= 0


def test_verify_names_the_altered_chunk(login, repository, storage):
    client = login("analyst1")
    evidence_id, _ = _seal(client)
    key = repository.evidence[UUID(evidence_id)].storage_key
    chunk = storage / key / "1.chunk"
    data = bytearray(chunk.read_bytes())
    data[10] ^= 0xFF
    chunk.write_bytes(bytes(data))

    result = client.post(f"{BASE}/{evidence_id}/verify").json()
    assert result["ok"] is False
    assert result["rule"] == "evidence.chunk_altered"
    assert "Chunk 1" in result["reason"]
    assert result["calculated_sha256"] != result["recorded_sha256"]
    assert _actions(repository, "evidence.verify")[-1]["outcome"] == "failure"


def test_verify_detects_a_replaced_file(login, repository, storage):
    client = login("analyst1")
    evidence_id, _ = _seal(client, data=PCAP, chunk=len(PCAP))
    key = repository.evidence[UUID(evidence_id)].storage_key
    (storage / key / "0.chunk").write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 100)
    result = client.post(f"{BASE}/{evidence_id}/verify").json()
    assert result["ok"] is False
    assert result["rule"] == "evidence.chunk_resized"


def test_verify_detects_a_deleted_chunk(login, repository, storage):
    client = login("analyst1")
    evidence_id, _ = _seal(client)
    key = repository.evidence[UUID(evidence_id)].storage_key
    (storage / key / "0.chunk").unlink()
    result = client.post(f"{BASE}/{evidence_id}/verify").json()
    assert result["ok"] is False
    assert result["rule"] == "evidence.chunk_missing"


def test_verify_detects_an_edited_manifest(login, repository):
    client = login("analyst1")
    evidence_id, _ = _seal(client)
    repository.manifests[UUID(evidence_id)]["manifest"]["original_filename"] = "innocent.pcap"
    result = client.post(f"{BASE}/{evidence_id}/verify").json()
    assert result["ok"] is False
    assert result["rule"] == "manifest.tampered"


# --- FR-4 / T2: custody transfer ----------------------------------------------------------


def _transfer(client, evidence_id, to_user_id, reason="Handover for lab analysis"):
    return client.post(
        f"{BASE}/{evidence_id}/custody", json={"to_user_id": str(to_user_id), "reason": reason}
    )


def test_valid_transfer_extends_the_chain(login, repository, analyst2_member):
    client = login("analyst1")
    evidence_id, _ = _seal(client)
    response = _transfer(client, evidence_id, analyst2_member.id)
    assert response.status_code == 201
    assert response.json()["sequence_no"] == 2
    assert repository.evidence[UUID(evidence_id)].current_custodian_id == analyst2_member.id
    log = client.get(f"{BASE}/{evidence_id}/custody").json()
    assert log["chain_intact"] is True


@pytest.mark.parametrize(
    ("recipient", "rule"),
    [
        ("analyst1", "custody.self_transfer"),
        ("viewer1", "custody.recipient_not_custodian"),
        ("analyst2", "custody.recipient_not_custodian"),  # not a member of this case
        ("gone1", "custody.recipient_unavailable"),
    ],
)
def test_invalid_transfers_are_rejected_and_logged(login, repository, recipient, rule):
    client = login("analyst1")
    evidence_id, _ = _seal(client)
    target = repository.get_user_by_username(recipient)
    response = _transfer(client, evidence_id, target.id)
    assert response.status_code == 422
    denied = [e for e in _actions(repository, "custody.transfer") if e["outcome"] == "denied"]
    assert denied[-1]["rule"] == rule
    assert len(repository.custody[UUID(evidence_id)]) == 1


def test_transfer_to_unknown_user_is_rejected(login):
    client = login("analyst1")
    evidence_id, _ = _seal(client)
    response = _transfer(client, evidence_id, UUID(int=12345))
    assert response.status_code == 422


def test_only_the_current_custodian_can_transfer(login, repository, analyst2_member):
    first = login("analyst1")
    evidence_id, _ = _seal(first)
    assert _transfer(first, evidence_id, analyst2_member.id).status_code == 201
    # analyst1 no longer holds it.
    response = _transfer(first, evidence_id, analyst2_member.id)
    assert response.status_code == 403
    assert _actions(repository, "custody.transfer")[-1]["rule"] == "custody.not_custodian"


def test_racing_transfer_gets_a_conflict(login, repository, analyst2_member, monkeypatch):
    """T4: the holder changes between the route's check and the write."""
    client = login("analyst1")
    evidence_id, _ = _seal(client)
    real_get = repository.get_evidence
    from dataclasses import replace

    def stale_get(eid):
        record = real_get(eid)
        # Simulate another request moving custody right after this one read the row.
        repository.evidence[eid] = replace(record, current_custodian_id=analyst2_member.id)
        return record

    monkeypatch.setattr(repository, "get_evidence", stale_get)
    response = _transfer(client, evidence_id, analyst2_member.id)
    assert response.status_code == 409
    assert _actions(repository, "custody.transfer")[-1]["rule"] == "custody.concurrent_change"


# --- Admin configuration: traceable rule change -------------------------------------------


def test_admin_policy_change_applies_and_is_traceable(login, repository):
    admin = login("admin1")
    current = admin.get("/api/v1/admin/config").json()
    assert current["version"] == 0
    assert ".pcap" in current["allowed_extensions"]

    response = admin.put(
        "/api/v1/admin/config",
        json={
            "max_upload_bytes": 4096,
            "allowed_extensions": [".pdf", ".log"],
            "reason": "Lab only accepts reports and logs this week",
            "expected_version": 0,
        },
    )
    assert response.status_code == 200, response.text
    assert response.json()["version"] == 1

    change = _actions(repository, "config.change")[-1]
    assert change["outcome"] == "success"
    assert change["details"]["before"]["allowed_extensions"] != change["details"]["after"]["allowed_extensions"]

    analyst = login("analyst1")
    rejected = _start(analyst)
    assert rejected.status_code == 422
    intake = _actions(repository, "evidence.intake_rejected")[-1]
    assert intake["rule"] == "file.type_not_allowed"
    assert intake["details"]["policy_config_version"] == 1

    history = admin.get("/api/v1/admin/config/history").json()
    assert [h["version"] for h in history] == [1]


def test_stale_policy_edit_is_a_conflict(login):
    admin = login("admin1")
    body = {"max_upload_bytes": 4096, "allowed_extensions": [".pdf"], "reason": "first", "expected_version": 0}
    assert admin.put("/api/v1/admin/config", json=body).status_code == 200
    assert admin.put("/api/v1/admin/config", json=body).status_code == 409


def test_policy_cannot_allow_a_type_without_a_content_check(login, repository):
    admin = login("admin1")
    response = admin.put(
        "/api/v1/admin/config",
        json={"max_upload_bytes": 4096, "allowed_extensions": [".exe"], "reason": "x" * 5, "expected_version": 0},
    )
    assert response.status_code == 422
    assert _actions(repository, "config.change")[-1]["rule"] == "config.unknown_type"


@pytest.mark.parametrize("username", ["analyst1", "viewer1"])
def test_only_admins_change_policy(login, username):
    client = login(username)
    assert client.get("/api/v1/admin/config").status_code == 403
    response = client.put(
        "/api/v1/admin/config",
        json={"max_upload_bytes": 4096, "allowed_extensions": [".pdf"], "reason": "nope", "expected_version": 0},
    )
    assert response.status_code == 403


# --- FR-7 / T6: reports and audit export -------------------------------------------------


def test_report_flags_tampered_item_with_its_rule(login, repository, storage):
    client = login("analyst1")
    good, _ = _seal(client)
    bad, _ = _seal(client)
    key = repository.evidence[UUID(bad)].storage_key
    (storage / key / "0.chunk").write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x01" * 508)

    report = client.get(f"/api/v1/cases/{CASE_ID}/report").json()
    assert report["summary"]["verdict"] == "INTEGRITY_COMPROMISED"
    ours = [f for f in report["findings"] if f["evidence_id"] in (good, bad)]
    assert [f["evidence_id"] for f in ours] == [bad]
    assert ours[0]["rule"] == "evidence.chunk_altered"
    assert len(report["report_sha256"]) == 64
    assert _actions(repository, "report.export")[-1]["details"]["verdict"] == "INTEGRITY_COMPROMISED"


def test_clean_report_is_verified_authentic(login):
    client = login("analyst1")
    _seal(client)
    report = client.get(f"/api/v1/cases/{CASE_ID}/report").json()
    # The fixture's pre-seeded item has no chunks on disk, so it is flagged; ours is clean.
    clean = [i for i in report["evidence_items"] if i["filename"] == "capture.pcap"]
    assert clean[0]["integrity"]["ok"] is True


def test_html_report_escapes_stored_values(login):
    client = login("analyst1")
    _seal(client, name="<img src=x onerror=alert(1)>.pcap")
    response = client.get(f"/api/v1/cases/{CASE_ID}/report?format=html")
    assert "script-src" not in response.headers["content-security-policy"]
    assert "default-src 'none'" in response.headers["content-security-policy"]
    html = response.text
    assert "<img src=x" not in html
    assert "&lt;img src=x onerror=alert(1)&gt;.pcap" in html


def test_pdf_report_is_a_pdf(login):
    client = login("analyst1")
    _seal(client)
    response = client.get(f"/api/v1/cases/{CASE_ID}/report?format=pdf")
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert response.content.startswith(b"%PDF-1.4")
    assert response.content.rstrip().endswith(b"%%EOF")


def test_viewer_cannot_export_report(login, repository):
    client = login("viewer1")
    response = client.get(f"/api/v1/cases/{CASE_ID}/report")
    assert response.status_code == 403
    assert response.json()["error"]["message"] == "You do not have access to this resource."
    assert _actions(repository, "access.denied")


def test_audit_export_contains_whole_verified_chain(login, repository):
    analyst = login("analyst1")
    _seal(analyst)
    admin = login("admin1")
    response = admin.get("/api/v1/audit/export")
    assert response.status_code == 200
    assert "attachment" in response.headers["content-disposition"]
    body = response.json()
    assert body["verification"]["ok"] is True
    assert body["verification"]["entries_checked"] == len(body["entries"])
    assert body["entries"][0]["previous_hash"] is None


def test_non_admin_cannot_export_audit(login):
    assert login("analyst1").get("/api/v1/audit/export").status_code == 403
