"""One fixed JSON encoding, so the same data always hashes to the same value."""

import json
from datetime import UTC, datetime
from typing import Any


def canonical_json(value: Any) -> bytes:
    """Encode as compact UTF-8 JSON with sorted keys. NaN and Infinity are refused."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def canonical_timestamp(moment: datetime) -> str:
    """Format as UTC with microseconds. Naive datetimes are refused as ambiguous."""
    if moment.tzinfo is None:
        raise ValueError("timestamp must be timezone-aware")
    return moment.astimezone(UTC).isoformat(timespec="microseconds")
