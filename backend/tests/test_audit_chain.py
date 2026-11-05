from datetime import UTC, datetime, timedelta, timezone

import pytest

from security_engine.audit_chain import compute_entry_hash, verify_chain


def _entry(sequence_no, previous_hash, **overrides):
    entry = {
        "sequence_no": sequence_no,
        "occurred_at": datetime(2026, 1, 1, 12, 0, sequence_no, tzinfo=UTC),
        "actor_user_id": "u1",
        "actor_role": "analyst",
        "action": "evidence.submit",
        "outcome": "success",
        "target_type": "evidence",
        "target_id": str(sequence_no),
        "request_id": "r1",
        "source_ip": "127.0.0.1",
        "rule": None,
        "policy_version": None,
        "details": {"n": sequence_no},
        "previous_hash": previous_hash,
    }
    entry.update(overrides)
    entry["entry_hash"] = compute_entry_hash(entry, previous_hash)
    return entry


def _chain(length=5):
    entries, previous = [], None
    for number in range(1, length + 1):
        entry = _entry(number, previous)
        entries.append(entry)
        previous = entry["entry_hash"]
    return entries


def test_intact_chain_passes():
    result, checked = verify_chain(_chain())
    assert result.ok and result.rule == "audit.chain_intact" and checked == 5


def test_empty_chain_passes():
    result, checked = verify_chain([])
    assert result.ok and checked == 0


@pytest.mark.parametrize(
    ("field", "value"),
    [("action", "evidence.delete"), ("outcome", "denied"), ("actor_user_id", "u2"), ("details", {"n": 99})],
)
def test_altered_entry_is_pinpointed(field, value):
    entries = _chain()
    entries[2][field] = value
    result, _ = verify_chain(entries)
    assert not result.ok and result.rule == "audit.entry_altered"
    assert "Entry 3" in result.reason


def test_removed_entry_is_detected():
    entries = _chain()
    del entries[2]
    result, _ = verify_chain(entries)
    assert not result.ok and result.rule == "audit.chain_broken"
    assert "Entry 4" in result.reason


def test_removed_first_entry_is_detected():
    result, _ = verify_chain(_chain()[1:])
    assert not result.ok and result.rule == "audit.chain_broken"


def test_reordered_entries_are_detected():
    entries = _chain()
    entries[1], entries[2] = entries[2], entries[1]
    result, _ = verify_chain(entries)
    assert not result.ok and result.rule == "audit.chain_broken"


def test_rehashing_one_entry_still_breaks_the_next_link():
    entries = _chain()
    entries[1]["action"] = "evidence.delete"
    entries[1]["entry_hash"] = compute_entry_hash(entries[1], entries[1]["previous_hash"])
    result, _ = verify_chain(entries)
    assert not result.ok and result.rule == "audit.chain_broken"
    assert "Entry 3" in result.reason


def test_same_instant_in_another_timezone_hashes_the_same():
    plus_five = timezone(timedelta(hours=5))
    utc_entry = _entry(1, None)
    local_entry = _entry(1, None, occurred_at=utc_entry["occurred_at"].astimezone(plus_five))
    assert utc_entry["entry_hash"] == local_entry["entry_hash"]


def test_naive_timestamps_are_refused():
    with pytest.raises(ValueError):
        _entry(1, None, occurred_at=datetime(2026, 1, 1))
