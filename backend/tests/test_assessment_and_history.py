"""Severity, recommended action and verification history (dashboard and demo history)."""

from uuid import UUID

import pytest

from app.api.routes import evidence as evidence_routes
from security_engine.assessment import (
    KNOWN_RULES,
    Confidence,
    Severity,
    assess,
    assess_evidence,
    worst,
)
from tests.conftest import CASE_ID
from tests.test_workflow import BASE, PCAP, _seal, _start

# Every failure rule the engine and the verify route can put in front of a user.
FAILURE_RULES = {
    "evidence.hash_mismatch", "evidence.chunk_altered", "evidence.chunk_resized",
    "evidence.chunk_missing", "chunks.missing", "chunks.unexpected", "chunks.count_changed",
    "manifest.tampered", "manifest.hash_disagrees", "manifest.missing",
    "custody.chain_broken", "custody.event_altered",
    "note.chain_broken", "note.content_tampered", "note.seal_invalid",
    "file.signature_mismatch", "file.type_mismatch", "file.binary_as_text",
    "file.type_not_allowed", "file.too_large", "file.empty",
    "file.name_path", "file.name_characters", "file.name_length",
    "upload.chunk_count_mismatch", "upload.chunk_too_large", "evidence.size_mismatch",
}


@pytest.fixture(autouse=True)
def storage(tmp_path, monkeypatch):
    monkeypatch.setattr(evidence_routes, "STORAGE_DIR", tmp_path)
    return tmp_path


# --- Engine -------------------------------------------------------------------------


def test_every_failure_rule_has_a_fixed_assessment():
    missing = FAILURE_RULES - KNOWN_RULES
    assert not missing, f"no severity or action for: {sorted(missing)}"
    for rule in FAILURE_RULES:
        result = assess(rule)
        assert result.severity != Severity.NONE, rule
        assert result.recommended_action, rule


def test_tampered_bytes_are_critical_and_certain():
    result = assess("evidence.chunk_altered")
    assert result.severity == Severity.CRITICAL
    assert result.confidence == Confidence.CERTAIN
    assert "re-acquire" in result.recommended_action


def test_content_checks_are_not_claimed_certain():
    """Magic bytes can be faked, so a type mismatch is high confidence, not certain."""
    assert assess("file.signature_mismatch").confidence == Confidence.HIGH


def test_an_intact_result_needs_no_action():
    result = assess("evidence.hash_intact")
    assert result.severity == Severity.NONE
    assert result.recommended_action.startswith("No action needed")


def test_unknown_rules_are_flagged_for_review_rather_than_passed():
    result = assess("something.new")
    assert result.severity == Severity.MEDIUM
    assert result.confidence == Confidence.LOW


@pytest.mark.parametrize(
    ("status", "rejection_rule", "last_rule", "expected_rule", "severity"),
    [
        ("uploading", None, None, "evidence.uploading", Severity.NONE),
        ("sealed", None, None, "evidence.not_verified", Severity.NONE),
        ("sealed", None, "evidence.hash_intact", "evidence.hash_intact", Severity.NONE),
        ("sealed", None, "evidence.chunk_missing", "evidence.chunk_missing", Severity.CRITICAL),
        ("rejected", "file.signature_mismatch", None, "file.signature_mismatch", Severity.MEDIUM),
    ],
)
def test_evidence_assessment_follows_status_and_latest_verification(
    status, rejection_rule, last_rule, expected_rule, severity
):
    result = assess_evidence(status, rejection_rule, last_rule)
    assert result.rule == expected_rule
    assert result.severity == severity


def test_worst_picks_the_most_severe():
    picked = worst([assess("evidence.hash_intact"), assess("file.too_large"), assess("manifest.tampered")])
    assert picked.rule == "manifest.tampered"
    assert worst([]) is None


# --- API ----------------------------------------------------------------------------


def _tamper(repository, storage, evidence_id, chunk_index=1):
    key = repository.evidence[UUID(evidence_id)].storage_key
    chunk = storage / key / f"{chunk_index}.chunk"
    original = chunk.read_bytes()
    damaged = bytearray(original)
    damaged[10] ^= 0xFF
    chunk.write_bytes(bytes(damaged))
    return chunk, original


def test_verify_returns_and_saves_severity_and_action(login, repository, storage):
    client = login("analyst1")
    evidence_id, _ = _seal(client)

    result = client.post(f"{BASE}/{evidence_id}/verify").json()

    assert result["severity"] == "none"
    assert result["confidence"] == "certain"
    assert result["recommended_action"].startswith("No action needed")
    assert result["verified_by_username"] == "analyst1"
    saved = repository.verifications[-1]
    assert str(saved.id) == result["id"]
    assert saved.rule == "evidence.hash_intact"
    audit_entry = [e for e in repository.audit if e["action"] == "evidence.verify"][-1]
    assert audit_entry["details"]["verification_id"] == result["id"]
    assert audit_entry["details"]["severity"] == "none"


def test_history_keeps_both_results_for_comparison(login, repository, storage):
    """The demo: verify a clean item, tamper with it, verify again, compare in history."""
    client = login("analyst1")
    evidence_id, _ = _seal(client)
    clean = client.post(f"{BASE}/{evidence_id}/verify").json()
    _tamper(repository, storage, evidence_id)
    tampered = client.post(f"{BASE}/{evidence_id}/verify").json()

    history = client.get(f"{BASE}/{evidence_id}/verifications").json()

    assert [h["id"] for h in history] == [tampered["id"], clean["id"]]  # newest first
    newest, oldest = history
    assert (oldest["ok"], oldest["severity"]) == (True, "none")
    assert (newest["ok"], newest["severity"], newest["rule"]) == (False, "critical", "evidence.chunk_altered")
    assert newest["calculated_sha256"] != oldest["calculated_sha256"]
    assert {c["rule"]: c["ok"] for c in oldest["checks"]}["evidence.hash_intact"] is True
    assert "re-acquire" in newest["recommended_action"]


def test_viewer_can_read_history_but_not_run_a_verify(login, repository, storage):
    evidence_id, _ = _seal(login("analyst1"))
    login("analyst1").post(f"{BASE}/{evidence_id}/verify")
    viewer = login("viewer1")

    assert viewer.post(f"{BASE}/{evidence_id}/verify").status_code == 403
    history = viewer.get(f"{BASE}/{evidence_id}/verifications")
    assert history.status_code == 200
    assert len(history.json()) == 1


def test_history_for_evidence_in_another_case_is_not_found(login, repository, storage):
    evidence_id, _ = _seal(login("analyst1"))
    other_case_evidence = repository.evidence[UUID(evidence_id)]
    from dataclasses import replace
    moved = replace(other_case_evidence, case_id=UUID(int=99))
    repository.evidence[moved.id] = moved

    response = login("analyst1").get(f"{BASE}/{evidence_id}/verifications")
    assert response.status_code == 404


def test_evidence_list_shows_assessment_and_last_verification(login, repository, storage):
    client = login("analyst1")
    verified_id, _ = _seal(client)
    unverified_id, _ = _seal(client, name="second.pcap")
    rejected = _start(client, data=b"not a pcap at all", chunk=64)
    rejected_id = rejected.json()["id"]
    client.put(f"{BASE}/{rejected_id}/chunks/0", content=b"not a pcap at all",
               headers={"Content-Type": "application/octet-stream"})
    client.post(f"{BASE}/{verified_id}/verify")
    _tamper(repository, storage, verified_id)
    client.post(f"{BASE}/{verified_id}/verify")

    items = {item["id"]: item for item in client.get(BASE).json()}

    verified = items[verified_id]
    assert verified["assessment"]["severity"] == "critical"
    assert verified["assessment"]["basis"] == "verification"
    assert verified["last_verification"]["ok"] is False
    unverified = items[unverified_id]
    assert unverified["assessment"]["rule"] == "evidence.not_verified"
    assert unverified["last_verification"] is None
    rejected_item = items[rejected_id]
    assert rejected_item["status"] == "rejected"
    assert rejected_item["assessment"]["severity"] == "medium"
    assert rejected_item["assessment"]["basis"] == "status"


def test_report_findings_carry_severity_and_action(login, repository, storage):
    client = login("analyst1")
    evidence_id, _ = _seal(client)
    _tamper(repository, storage, evidence_id)

    report = client.get(f"/api/v1/cases/{CASE_ID}/report").json()
    finding = next(f for f in report["findings"] if f["evidence_id"] == evidence_id)
    assert finding["severity"] == "critical"
    assert "re-acquire" in finding["recommended_action"]

    html = client.get(f"/api/v1/cases/{CASE_ID}/report", params={"format": "html"}).text
    assert "CRITICAL" in html and "Recommended action:" in html
