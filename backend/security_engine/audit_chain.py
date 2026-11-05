"""Hash chain for the audit log.

Each entry's hash covers the previous entry's hash, so changing, removing or
reordering any stored entry breaks every link after it. That is detectable even
by someone who distrusts the database triggers.
"""

from collections.abc import Iterable, Mapping
from datetime import datetime
from typing import Any

from .canonical import canonical_json, canonical_timestamp
from .hashing import digests_match, sha256_bytes
from .results import CheckResult

_HASHED_FIELDS = (
    "occurred_at",
    "actor_user_id",
    "actor_role",
    "action",
    "outcome",
    "target_type",
    "target_id",
    "request_id",
    "source_ip",
    "rule",
    "policy_version",
    "details",
)


def compute_entry_hash(entry: Mapping[str, Any], previous_hash: str | None) -> str:
    """Hash the audit fields of an entry together with the previous entry's hash."""
    payload: dict[str, Any] = {name: entry[name] for name in _HASHED_FIELDS}
    occurred_at = payload["occurred_at"]
    if isinstance(occurred_at, datetime):
        payload["occurred_at"] = canonical_timestamp(occurred_at)
    payload["previous_hash"] = previous_hash
    return sha256_bytes(canonical_json(payload))


def verify_chain(entries: Iterable[Mapping[str, Any]]) -> tuple[CheckResult, int]:
    """Walk entries in sequence order. Returns the result and the entries checked."""
    previous_hash: str | None = None
    checked = 0

    for entry in entries:
        checked += 1
        sequence = entry["sequence_no"]
        if entry["previous_hash"] != previous_hash:
            return (
                CheckResult(
                    False,
                    "audit.chain_broken",
                    f"Entry {sequence} does not link to the entry before it, "
                    "so an entry was removed or reordered.",
                ),
                checked,
            )
        if not digests_match(compute_entry_hash(entry, previous_hash), entry["entry_hash"]):
            return (
                CheckResult(
                    False,
                    "audit.entry_altered",
                    f"Entry {sequence} does not match its recorded hash, so it was altered.",
                ),
                checked,
            )
        previous_hash = entry["entry_hash"]

    return CheckResult(True, "audit.chain_intact", f"All {checked} entries are intact."), checked
