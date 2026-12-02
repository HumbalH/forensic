"""FR-1 to FR-7: each module validates input, reports a clear result, and records
security-relevant actions without keeping data it does not need.

Every test checks all three where they apply: the status and message the user
gets, the audit entry with its named rule, and what that entry leaves out.
"""

from uuid import UUID, uuid4

import pytest

from security_engine.text_validation import validate_free_text
from tests.conftest import CASE_ID, OTHER_CASE_ID, PASSWORD
from tests.test_workflow import BASE, _seal, _start, storage  # noqa: F401 - fixture

CASE = f"/api/v1/cases/{CASE_ID}"
RLO = "‮"  # right-to-left override, used to disguise text


def _last(repository, action):
    entries = [e for e in repository.audit if e["action"] == action]
    assert entries, f"no {action} entry was recorded"
    return entries[-1]


def _no_value_anywhere(repository, secret):
    assert all(secret not in str(e) for e in repository.audit)


# --- shared engine check -------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "multiline", "rule"),
    [
        ("plain text", False, "text.ok"),
        ("two\nlines", True, "text.ok"),
        ("two\nlines", False, "text.line_break"),
        (f"invoice{RLO}fdp.exe", False, "text.hidden_characters"),
        ("zero​width", True, "text.hidden_characters"),
        ("bell\x07", True, "text.hidden_characters"),
        ("", False, "text.length"),
    ],
)
def test_free_text_rules(text, multiline, rule):
    check = validate_free_text(text, "field", min_length=1, max_length=50, multiline=multiline)
    assert check.rule == rule
    assert check.ok == (rule == "text.ok")


# --- FR-1: case roles ----------------------------------------------------------------


def test_analyst_cannot_add_members_even_on_own_case(login, repository):
    analyst2 = repository.users["analyst2"]
    response = login("analyst1").post(
        f"{CASE}/members", json={"user_id": str(analyst2.id), "role": "analyst"}
    )
    assert response.status_code == 403
    assert (CASE_ID, analyst2.id) not in repository.case_roles
    entry = _last(repository, "access.denied")
    assert entry["details"]["permission"] == "case:manage_members"


def test_admin_adds_member_and_it_is_audited(login, repository):
    analyst2 = repository.users["analyst2"]
    response = login("admin1").post(
        f"{CASE}/members", json={"user_id": str(analyst2.id), "role": "analyst"}
    )
    assert response.status_code == 201
    entry = _last(repository, "case.member_add")
    assert (entry["outcome"], entry["rule"]) == ("success", "case.member_added")
    assert entry["details"]["previous_role"] is None


def test_role_change_records_the_previous_role(login, repository):
    analyst1 = repository.users["analyst1"]
    response = login("admin1").post(
        f"{CASE}/members", json={"user_id": str(analyst1.id), "role": "viewer"}
    )
    assert response.status_code == 201
    entry = _last(repository, "case.member_role_change")
    assert entry["details"]["previous_role"] == "analyst"
    assert entry["details"]["role"] == "viewer"


def test_adding_an_existing_member_again_is_refused(login, repository):
    analyst1 = repository.users["analyst1"]
    response = login("admin1").post(
        f"{CASE}/members", json={"user_id": str(analyst1.id), "role": "analyst"}
    )
    assert response.status_code == 409
    assert "already analyst" in response.json()["error"]["message"]
    assert _last(repository, "case.member_add")["rule"] == "case.member_exists"


@pytest.mark.parametrize(
    ("target", "role", "status", "rule"),
    [
        ("viewer1", "analyst", 422, "case.viewer_role_only"),
        ("admin1", "viewer", 422, "case.member_is_admin"),
        ("gone1", "analyst", 404, "case.member_unavailable"),
    ],
)
def test_member_add_refusals_are_audited(login, repository, target, role, status, rule):
    user_id = repository.users[target].id
    response = login("admin1").post(f"{CASE}/members", json={"user_id": str(user_id), "role": role})
    assert response.status_code == status
    entry = _last(repository, "case.member_add")
    assert (entry["outcome"], entry["rule"]) == ("denied", rule)


def test_member_add_to_missing_case_is_a_clear_404(login, repository):
    analyst2 = repository.users["analyst2"]
    response = login("admin1").post(
        f"/api/v1/cases/{OTHER_CASE_ID}/members",
        json={"user_id": str(analyst2.id), "role": "analyst"},
    )
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "NOT_FOUND"
    assert _last(repository, "case.member_add")["rule"] == "case.not_found"


def test_case_title_with_hidden_characters_is_refused_and_logged(login, repository):
    response = login("analyst1").post(
        "/api/v1/cases", json={"case_number": "CASE-900", "title": f"Phishing{RLO}gpj.exe"}
    )
    assert response.status_code == 422
    assert "invisible" in response.json()["error"]["message"]
    assert _last(repository, "case.create")["rule"] == "text.hidden_characters"


def test_duplicate_case_number_is_a_logged_conflict(login, repository):
    response = login("analyst1").post(
        "/api/v1/cases", json={"case_number": "CASE-001", "title": "Again"}
    )
    assert response.status_code == 409
    assert _last(repository, "case.create")["rule"] == "case.number_taken"


# --- FR-1 (accounts): login and user creation ---------------------------------------


def test_login_normalises_username_case_and_spaces(client):
    response = client.post(
        "/api/v1/auth/login", json={"username": "  Analyst1 ", "password": PASSWORD}
    )
    assert response.status_code == 200


def test_login_refuses_usernames_outside_the_account_format(client, repository):
    response = client.post(
        "/api/v1/auth/login", json={"username": "admin' --", "password": "SECRET-PW-123"}
    )
    assert response.status_code == 422
    entry = _last(repository, "request.rejected")
    assert entry["rule"] == "input.schema_invalid"
    assert entry["details"]["fields"] == [
        {"field": "body.username", "type": "string_pattern_mismatch"}
    ]
    _no_value_anywhere(repository, "SECRET-PW-123")
    _no_value_anywhere(repository, "admin' --")


def test_password_spraying_from_one_address_is_limited(client, repository, app):
    app.state.login_ip_limiter._max_failures = 3
    for number in range(3):
        repository.create_user(f"spray{number}", "unused-hash", "analyst")
        client.post("/api/v1/auth/login", json={"username": f"spray{number}", "password": "x"})
    # A fourth account, never tried before, is now blocked from this address.
    response = client.post(
        "/api/v1/auth/login", json={"username": "analyst1", "password": PASSWORD}
    )
    assert response.status_code == 429
    assert _last(repository, "auth.login")["rule"] == "auth.rate_limited"


def test_refused_user_creation_is_audited_without_the_password(login, repository):
    client = login("admin1")
    weak = client.post(
        "/api/v1/admin/users",
        json={"username": "newbie", "password": "short-pw", "role": "analyst"},
    )
    assert weak.status_code == 422
    assert _last(repository, "user.create")["rule"] == "password.too_short"

    taken = client.post(
        "/api/v1/admin/users",
        json={"username": "analyst1", "password": "long-enough-password", "role": "analyst"},
    )
    assert taken.status_code == 409
    assert _last(repository, "user.create")["rule"] == "user.username_taken"
    _no_value_anywhere(repository, "short-pw")
    _no_value_anywhere(repository, "long-enough-password")


# --- FR-2: chunked upload ------------------------------------------------------------


def test_malformed_media_type_is_refused_before_policy(login):
    response = _start(login("analyst1"), media="<script>/x")
    assert response.status_code == 422


def test_chunk_refusals_are_audited_with_their_rule(login, repository):
    client = login("analyst1")
    evidence_id = _start(client).json()["id"]
    url = f"{BASE}/{evidence_id}/chunks"
    headers = {"Content-Type": "application/octet-stream"}

    assert client.put(f"{url}/99", content=b"x", headers=headers).status_code == 400
    assert _last(repository, "evidence.chunk_rejected")["rule"] == "upload.chunk_index_out_of_range"

    assert client.put(f"{url}/0", content=b"", headers=headers).status_code == 400
    assert _last(repository, "evidence.chunk_rejected")["rule"] == "upload.chunk_empty"

    assert client.put(f"{url}/0", content=b"\xd4" * 600, headers=headers).status_code == 400
    assert _last(repository, "evidence.chunk_rejected")["rule"] == "upload.chunk_exceeds_declared"


def test_incomplete_finalize_is_audited(login, repository):
    client = login("analyst1")
    evidence_id = _start(client).json()["id"]
    response = client.post(f"{BASE}/{evidence_id}/finalize")
    assert response.status_code == 400
    entry = _last(repository, "evidence.finalize_rejected")
    assert entry["outcome"] == "denied" and entry["rule"].startswith("chunks.")


def test_finalizing_twice_is_a_logged_conflict(login, repository):
    client = login("analyst1")
    evidence_id, _ = _seal(client)
    assert client.post(f"{BASE}/{evidence_id}/finalize").status_code == 409
    assert _last(repository, "evidence.finalize_rejected")["rule"] == "upload.not_open"


def test_evidence_id_from_another_case_is_refused_and_logged(login, repository):
    client = login("analyst1")
    foreign = uuid4()
    response = client.get(f"{BASE}/{foreign}/custody")
    assert response.status_code == 404
    entry = _last(repository, "evidence.lookup")
    assert entry["rule"] == "evidence.not_in_case"
    assert entry["details"]["evidence_id"] == str(foreign)


# --- FR-3: SHA-256 manifest ----------------------------------------------------------


def test_manifest_endpoint_returns_every_chunk_hash(login):
    client = login("analyst1")
    evidence_id, sealed = _seal(client)
    response = login("viewer1").get(f"{BASE}/{evidence_id}/manifest")
    assert response.status_code == 200
    body = response.json()
    assert body["manifest_ok"] is True and body["rule"] == "manifest.intact"
    assert body["manifest_sha256"] == sealed["manifest_sha256"]
    assert body["manifest"]["file_sha256"] == sealed["file_sha256"]
    assert len(body["manifest"]["chunks"]) == sealed["total_chunks"]


def test_edited_manifest_is_reported_and_logged(login, repository):
    client = login("analyst1")
    evidence_id, _ = _seal(client)
    repository.manifests[UUID(evidence_id)]["manifest"]["file_sha256"] = "0" * 64
    body = client.get(f"{BASE}/{evidence_id}/manifest").json()
    assert body["manifest_ok"] is False
    assert _last(repository, "evidence.manifest_check")["outcome"] == "failure"


def test_unsealed_item_has_no_manifest(login):
    client = login("analyst1")
    evidence_id = _start(client).json()["id"]
    response = client.get(f"{BASE}/{evidence_id}/manifest")
    assert response.status_code == 404
    assert "uploading" in response.json()["error"]["message"]


def test_verifying_unsealed_evidence_is_logged(login, repository):
    client = login("analyst1")
    evidence_id = _start(client).json()["id"]
    assert client.post(f"{BASE}/{evidence_id}/verify").status_code == 400
    assert _last(repository, "evidence.verify")["rule"] == "evidence.not_sealed"


# --- FR-4: custody transfer ----------------------------------------------------------


def test_transfer_reason_with_hidden_characters_is_refused(login, repository):
    client = login("analyst1")
    evidence_id, _ = _seal(client)
    analyst2 = repository.users["analyst2"]
    repository.case_roles[(CASE_ID, analyst2.id)] = "analyst"
    response = client.post(
        f"{BASE}/{evidence_id}/custody",
        json={"to_user_id": str(analyst2.id), "reason": f"handover{RLO}"},
    )
    assert response.status_code == 422
    assert _last(repository, "custody.transfer")["rule"] == "text.hidden_characters"


def test_successful_transfer_audit_links_to_the_chain_not_the_reason(login, repository):
    client = login("analyst1")
    evidence_id, _ = _seal(client)
    analyst2 = repository.users["analyst2"]
    repository.case_roles[(CASE_ID, analyst2.id)] = "analyst"
    reason = "Handover to lab for memory analysis"
    response = client.post(
        f"{BASE}/{evidence_id}/custody", json={"to_user_id": str(analyst2.id), "reason": reason}
    )
    assert response.status_code == 201
    entry = _last(repository, "custody.transfer")
    assert entry["details"]["event_hash"] == response.json()["event_hash"]
    assert "reason" not in entry["details"]


# --- FR-5: sealed notes --------------------------------------------------------------


def test_note_read_is_audited_without_contents(login, repository):
    client = login("analyst1")
    evidence_id, _ = _seal(client)
    secret = "Suspect J. Doe confirmed at 10.0.0.5"
    assert client.post(f"{BASE}/{evidence_id}/notes", json={"content": secret}).status_code == 201
    assert client.get(f"{BASE}/{evidence_id}/notes").status_code == 200

    sealed = _last(repository, "note.sealed")
    assert sealed["details"]["note_sha256"]
    read = _last(repository, "note.read")
    assert (read["outcome"], read["rule"]) == ("success", "notes.intact")
    assert read["details"]["notes_returned"] == 1
    _no_value_anywhere(repository, secret)


def test_note_with_hidden_characters_is_refused_without_logging_it(login, repository):
    client = login("analyst1")
    evidence_id, _ = _seal(client)
    text = f"see attachment{RLO}fdp.exe"
    response = client.post(f"{BASE}/{evidence_id}/notes", json={"content": text})
    assert response.status_code == 422
    assert _last(repository, "note.seal")["rule"] == "text.hidden_characters"
    _no_value_anywhere(repository, text)


def test_multi_line_note_is_accepted(login):
    client = login("analyst1")
    evidence_id, _ = _seal(client)
    response = client.post(f"{BASE}/{evidence_id}/notes", json={"content": "line 1\nline 2"})
    assert response.status_code == 201


# --- FR-6: access audit --------------------------------------------------------------


def test_audit_read_records_what_was_asked_for(login, repository):
    login("admin1").get("/api/v1/audit/events", params={"action": "auth.login", "limit": 10})
    entry = _last(repository, "audit.read")
    assert entry["details"]["action_filter"] == "auth.login"
    assert entry["details"]["limit"] == 10


def test_bad_audit_filter_is_refused_and_logged(login, repository):
    response = login("admin1").get("/api/v1/audit/events", params={"action": "DROP TABLE"})
    assert response.status_code == 422
    entry = _last(repository, "request.rejected")
    assert entry["details"]["route"] == "/audit/events"
    _no_value_anywhere(repository, "DROP TABLE")


# --- FR-7: verification and report --------------------------------------------------


def test_report_for_missing_case_is_a_logged_404(login, repository):
    response = login("admin1").get(f"/api/v1/cases/{OTHER_CASE_ID}/report")
    assert response.status_code == 404
    assert _last(repository, "report.export")["rule"] == "case.not_found"


def test_report_never_carries_note_contents(login, repository):
    client = login("analyst1")
    evidence_id, _ = _seal(client)
    secret = "Informant name: R. Roe"
    client.post(f"{BASE}/{evidence_id}/notes", json={"content": secret})
    for fmt in ("json", "html", "pdf"):
        response = client.get(f"{CASE}/report", params={"format": fmt})
        assert response.status_code == 200
        assert secret.encode() not in response.content
    assert _last(repository, "report.export")["rule"].startswith("report.verdict.")


def test_policy_change_reason_is_checked(login, repository):
    response = login("admin1").put(
        "/api/v1/admin/config",
        json={
            "max_upload_bytes": 1024 * 1024,
            "allowed_extensions": [".pcap"],
            "reason": f"tidy{RLO}",
            "expected_version": 0,
        },
    )
    assert response.status_code == 422
    assert _last(repository, "config.change")["rule"] == "text.hidden_characters"
