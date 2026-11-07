"""Hash chain and validation for custody events (FR-4)."""

from collections.abc import Iterable, Mapping
from datetime import datetime
from typing import Any

from .canonical import canonical_json, canonical_timestamp
from .hashing import digests_match, sha256_bytes
from .results import CheckResult

_CUSTODY_HASHED_FIELDS = (
    "sequence_no",
    "evidence_id",
    "event_type",
    "from_user_id",
    "to_user_id",
    "reason",
    "evidence_sha256",
    "occurred_at",
)


def compute_custody_event_hash(event: Mapping[str, Any], previous_hash: str | None) -> str:
    """Hash the event fields together with the previous event's hash."""
    payload: dict[str, Any] = {
        name: str(event[name]) if name.endswith("_id") and event[name] is not None else event[name]
        for name in _CUSTODY_HASHED_FIELDS
    }
    occurred_at = payload["occurred_at"]
    if isinstance(occurred_at, datetime):
        payload["occurred_at"] = canonical_timestamp(occurred_at)
    payload["previous_hash"] = previous_hash
    return sha256_bytes(canonical_json(payload))


def verify_custody_chain(events: Iterable[Mapping[str, Any]]) -> tuple[CheckResult, int]:
    """Walk custody events for an evidence item and verify the unbroken chain."""
    previous_hash: str | None = None
    checked = 0

    for event in events:
        checked += 1
        sequence = event["sequence_no"]
        if event["previous_hash"] != previous_hash:
            return (
                CheckResult(
                    False,
                    "custody.chain_broken",
                    f"Custody event {sequence} does not link to the event before it.",
                ),
                checked,
            )
        computed = compute_custody_event_hash(event, previous_hash)
        if not digests_match(computed, event["event_hash"]):
            return (
                CheckResult(
                    False,
                    "custody.event_altered",
                    f"Custody event {sequence} does not match its recorded hash.",
                ),
                checked,
            )
        previous_hash = event["event_hash"]

    return (
        CheckResult(True, "custody.chain_intact", f"All {checked} custody events are intact."),
        checked,
    )

