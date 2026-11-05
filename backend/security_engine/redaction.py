"""Keep secrets and unnecessary personal data out of the audit log."""

import re
from collections.abc import Mapping
from typing import Any

from .hashing import sha256_bytes

REDACTED = "[REDACTED]"
_SENSITIVE_KEY = re.compile(
    r"pass(word|wd|phrase)?|pwd|secret|token|cookie|authorization|api[-_]?key|private[-_]?key|session",
    re.IGNORECASE,
)


def redact(details: Mapping[str, Any]) -> dict[str, Any]:
    """Replace the values of sensitive-looking keys, at any depth."""
    return {
        str(key): REDACTED if _SENSITIVE_KEY.search(str(key)) else _redact_value(value)
        for key, value in details.items()
    }


def _redact_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        return redact(value)
    if isinstance(value, (list, tuple)):
        return [_redact_value(item) for item in value]
    return value


def fingerprint(value: str) -> str:
    """A stable reference to a value that does not reveal it.

    Used for submitted usernames on failed logins, since people sometimes type a
    password into the username box.
    """
    return sha256_bytes(value.encode("utf-8"))[:16]
