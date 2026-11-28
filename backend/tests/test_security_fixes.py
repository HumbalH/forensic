"""Regression tests for the report escaping, chunk swapping and custody transfer fixes."""

from dataclasses import replace
from uuid import UUID, uuid4

import pytest

from app.api.routes import evidence as evidence_routes
from security_engine.hashing import sha256_bytes
from tests.conftest import CASE_ID

CASE = f"/api/v1/cases/{CASE_ID}"
SEALED_ID = UUID("00000000-0000-0000-0000-000000000000")
CHUNK_A = b"first chunk of the log\n"
CHUNK_B = b"a different first chunk\n"
CHUNK_C = b"second chunk\n"


@pytest.fixture(autouse=True)
def storage(tmp_path, monkeypatch):
    """Keep evidence files written by these tests out of the real storage folder."""
    monkeypatch.setattr(evidence_routes, "STORAGE_DIR", tmp_path)
    return tmp_path


def _user_id(repository, username):
    return repository.get_user_by_username(username).id


def _start_upload(client, total_chunks=2):
    response = client.post(
        f"{CASE}/evidence",
        json={
            "original_filename": "syslog.log",
            "media_type": "text/plain",
            "declared_size_bytes": len(CHUNK_A) + len(CHUNK_C),
            "chunk_size_bytes": 64,
            "total_chunks": total_chunks,
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def _put_chunk(client, evidence_id, index, data):
    return client.put(
        f"{CASE}/evidence/{evidence_id}/chunks/{index}",
        content=data,
        headers={"Content-Type": "application/octet-stream"},
    )


def _actions(repository):
    return [(e["action"], e["outcome"], e["rule"]) for e in repository.audit]


# --- HTML report --------------------------------------------------------------


def test_html_report_escapes_user_supplied_values(login, repository):
    payload = "<img src=x onerror=alert(1)>"
    repository.cases[CASE_ID] = replace(repository.cases[CASE_ID], title="<script>alert(1)</script>")
    repository.evidence[SEALED_ID] = replace(
        repository.evidence[SEALED_ID], original_filename=f"{payload}.png"
    )

    response = login("analyst1").get(f"{CASE}/report", params={"format": "html"})

    assert response.status_code == 200
    body = response.text
    assert payload not in body
    assert "<script>alert(1)</script>" not in body
    assert "&lt;img src=x onerror=alert(1)&gt;.png" in body
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in body
    csp = response.headers["content-security-policy"]
    assert "default-src 'none'" in csp
    assert "script-src" not in csp


# --- Chunked upload -------------------------------------------------------------


def test_same_chunk_can_be_resent(login, repository, storage):
    client = login("analyst1")
    ev = _start_upload(client)

    assert _put_chunk(client, ev["id"], 0, CHUNK_A).status_code == 200
    assert _put_chunk(client, ev["id"], 0, CHUNK_A).status_code == 200

    chunk_dir = storage / repository.evidence[UUID(ev["id"])].storage_key
    assert (chunk_dir / "0.chunk").read_bytes() == CHUNK_A
    assert sorted(p.name for p in chunk_dir.iterdir()) == ["0.chunk"]


def test_different_bytes_for_a_received_chunk_are_refused(login, repository, storage):
    client = login("analyst1")
    ev = _start_upload(client)
    assert _put_chunk(client, ev["id"], 0, CHUNK_A).status_code == 200

    swap = _put_chunk(client, ev["id"], 0, CHUNK_B)

    assert swap.status_code == 409
    assert swap.json()["error"]["code"] == "CONFLICT"
    assert ("evidence.chunk_conflict", "denied", "evidence.chunk_already_received") in _actions(
        repository
    )
    # The bytes on disk are still the ones that were recorded, and no temp files remain.
    record = repository.evidence[UUID(ev["id"])]
    chunk_dir = storage / record.storage_key
    assert (chunk_dir / "0.chunk").read_bytes() == CHUNK_A
    assert sorted(p.name for p in chunk_dir.iterdir()) == ["0.chunk"]

    # Sealing uses the original bytes.
    assert _put_chunk(client, ev["id"], 1, CHUNK_C).status_code == 200
    sealed = client.post(f"{CASE}/evidence/{ev['id']}/finalize")
    assert sealed.status_code == 200, sealed.text
    assert sealed.json()["file_sha256"] == sha256_bytes(CHUNK_A + CHUNK_C)


def test_finalize_refuses_a_chunk_changed_on_disk(login, repository, storage):
    client = login("analyst1")
    ev = _start_upload(client)
    assert _put_chunk(client, ev["id"], 0, CHUNK_A).status_code == 200
    assert _put_chunk(client, ev["id"], 1, CHUNK_C).status_code == 200
    record = repository.evidence[UUID(ev["id"])]
    (storage / record.storage_key / "0.chunk").write_bytes(CHUNK_B)

    response = client.post(f"{CASE}/evidence/{ev['id']}/finalize")

    assert response.status_code == 422
    rejected = repository.evidence[UUID(ev["id"])]
    assert rejected.status == "rejected"
    assert rejected.rejection_rule == "evidence.chunk_mismatch"
    assert UUID(ev["id"]) not in repository.manifests


def test_verify_names_the_altered_chunk(login, repository, storage):
    client = login("analyst1")
    ev = _start_upload(client)
    assert _put_chunk(client, ev["id"], 0, CHUNK_A).status_code == 200
    assert _put_chunk(client, ev["id"], 1, CHUNK_C).status_code == 200
    assert client.post(f"{CASE}/evidence/{ev['id']}/finalize").status_code == 200

    intact = client.post(f"{CASE}/evidence/{ev['id']}/verify").json()
    assert intact["ok"] is True and intact["altered_chunks"] == []

    record = repository.evidence[UUID(ev["id"])]
    (storage / record.storage_key / "1.chunk").write_bytes(b"tampered\n")
    result = client.post(f"{CASE}/evidence/{ev['id']}/verify").json()

    assert result["ok"] is False
    assert result["rule"] == "evidence.hash_mismatch"
    assert result["altered_chunks"] == [1]
    assert "chunk(s) 1" in result["reason"]


# --- Custody transfer -----------------------------------------------------------


@pytest.mark.parametrize(
    "recipient",
    ["analyst2", "viewer1", "admin1", "gone1", "unknown"],
    ids=["analyst-not-on-case", "viewer-on-case", "admin", "disabled", "no-such-user"],
)
def test_custody_only_goes_to_an_active_analyst_on_the_case(login, repository, recipient):
    if recipient == "gone1":
        repository.case_roles[(CASE_ID, _user_id(repository, "gone1"))] = "analyst"
    to_user_id = uuid4() if recipient == "unknown" else _user_id(repository, recipient)

    response = login("analyst1").post(
        f"{CASE}/evidence/{SEALED_ID}/custody",
        json={"to_user_id": str(to_user_id), "reason": "Hand over for analysis"},
    )

    assert response.status_code == 422
    assert response.json()["error"]["message"] == "The recipient must be an active analyst on this case."
    assert repository.evidence[SEALED_ID].current_custodian_id == _user_id(repository, "analyst1")
    assert ("custody.transfer", "denied", "custody.recipient_ineligible") in _actions(repository)


def test_custody_goes_to_an_analyst_on_the_case(login, repository):
    analyst2 = _user_id(repository, "analyst2")
    repository.case_roles[(CASE_ID, analyst2)] = "analyst"

    response = login("analyst1").post(
        f"{CASE}/evidence/{SEALED_ID}/custody",
        json={"to_user_id": str(analyst2), "reason": "Hand over for analysis"},
    )

    assert response.status_code == 201, response.text
    assert repository.evidence[SEALED_ID].current_custodian_id == analyst2


def test_a_transfer_that_loses_a_race_is_refused(login, repository, monkeypatch):
    """Both requests read the evidence while analyst1 held it; only the first may win."""
    analyst2 = _user_id(repository, "analyst2")
    analyst3 = repository.create_user("analyst3", "x", "analyst").id
    repository.case_roles[(CASE_ID, analyst2)] = "analyst"
    repository.case_roles[(CASE_ID, analyst3)] = "analyst"
    stale = repository.evidence[SEALED_ID]
    client = login("analyst1")

    first = client.post(
        f"{CASE}/evidence/{SEALED_ID}/custody",
        json={"to_user_id": str(analyst2), "reason": "First transfer"},
    )
    assert first.status_code == 201

    # The second request still sees the record as it was before the first committed.
    monkeypatch.setattr(repository, "get_evidence", lambda evidence_id: stale)
    second = client.post(
        f"{CASE}/evidence/{SEALED_ID}/custody",
        json={"to_user_id": str(analyst3), "reason": "Second transfer"},
    )

    assert second.status_code == 409
    assert second.json()["error"]["code"] == "CONFLICT"
    assert repository.evidence[SEALED_ID].current_custodian_id == analyst2
    assert [e.to_user_id for e in repository.custody[SEALED_ID]] == [analyst2]
    assert ("custody.transfer", "denied", "custody.custodian_changed") in _actions(repository)
