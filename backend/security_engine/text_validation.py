"""Checks for free text that people type: case titles, custody reasons, notes.

This text is hashed into chains, printed in reports and shown to other users, so
it must be exactly what it looks like. Control characters and invisible format
characters (such as the right-to-left override) are refused rather than stripped:
silently changing sealed text would make its hash describe something the author
never wrote.
"""

import unicodedata

from .results import CheckResult

# Line breaks and tabs are ordinary in multi-line notes and reasons.
_ALLOWED_CONTROLS = frozenset("\n\r\t")


def validate_free_text(
    value: str, field: str, *, min_length: int, max_length: int, multiline: bool = False
) -> CheckResult:
    """Accept plain text of a bounded length; name the rule when refusing."""
    if not min_length <= len(value) <= max_length:
        return CheckResult(
            False,
            "text.length",
            f"The {field} must be {min_length} to {max_length} characters long.",
        )
    for char in value:
        if char in _ALLOWED_CONTROLS:
            if multiline:
                continue
            return CheckResult(
                False, "text.line_break", f"The {field} must be a single line."
            )
        # Category C: control (Cc), format (Cf, e.g. bidi overrides, zero-width),
        # surrogate, private use and unassigned code points.
        if unicodedata.category(char).startswith("C"):
            return CheckResult(
                False,
                "text.hidden_characters",
                f"The {field} contains control or invisible characters.",
            )
    return CheckResult(True, "text.ok", f"The {field} is acceptable.")
