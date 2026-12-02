"""Severity, confidence and recommended action for every decision the engine makes.

Each rule name maps to one fixed assessment, so the same result always gets the
same severity and advice, and a reviewer can look the rule up here to see why.
"""

from dataclasses import dataclass
from enum import StrEnum

ASSESSMENT_VERSION = "1"


class Severity(StrEnum):
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# Higher sorts first, so a case summary can lead with its worst item.
SEVERITY_ORDER = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.NONE: 0,
}


class Confidence(StrEnum):
    # A cryptographic comparison: the bytes either match the recorded hash or not.
    CERTAIN = "certain"
    # A content check such as magic bytes, which a crafted file could get past.
    HIGH = "high"
    # A rule this table does not know; the reason text is all there is to go on.
    LOW = "low"


@dataclass(frozen=True)
class Assessment:
    rule: str
    severity: Severity
    confidence: Confidence
    recommended_action: str
    assessment_version: str = ASSESSMENT_VERSION


_COMPROMISED_COPY = (
    "Treat this stored copy as compromised: do not use it or export it as evidence. "
    "Isolate the storage, re-acquire the item from its original source, and review "
    "the audit log for who had access."
)
_MISSING_PART = (
    "Part of the file is missing from storage. Restore it from a verified backup or "
    "re-acquire the item, then verify again before relying on it."
)
_RECORD_TAMPERED = (
    "The sealed record was changed, not necessarily the file. Escalate to an "
    "administrator to review database access, and do not issue a report until resolved."
)
_CHAIN_BROKEN = (
    "The history for this item was edited after it was recorded. Escalate to an "
    "administrator, preserve the audit export, and do not rely on this chain until resolved."
)
_WRONG_CONTENT = (
    "The content does not match its declared type. Examine the file's real type in an "
    "isolated environment, then submit it again with the correct type."
)
_POLICY_REJECTED = (
    "Refused by the current intake policy. Ask an administrator whether this type or "
    "size should be allowed, or submit the evidence in an accepted format."
)
_BAD_NAME = "Rename the file to a plain name without path or hidden characters, then submit it again."
_BAD_UPLOAD = "The upload was malformed. Start a new intake and send the file again."

_TABLE: dict[str, tuple[Severity, Confidence, str]] = {
    # Verification of sealed evidence
    "evidence.hash_intact": (
        Severity.NONE,
        Confidence.CERTAIN,
        "No action needed. The stored file matches the hash recorded when it was sealed.",
    ),
    "evidence.hash_mismatch": (Severity.CRITICAL, Confidence.CERTAIN, _COMPROMISED_COPY),
    "evidence.chunk_altered": (Severity.CRITICAL, Confidence.CERTAIN, _COMPROMISED_COPY),
    "evidence.chunk_resized": (Severity.CRITICAL, Confidence.CERTAIN, _COMPROMISED_COPY),
    "evidence.chunk_missing": (Severity.CRITICAL, Confidence.CERTAIN, _MISSING_PART),
    "chunks.intact": (Severity.NONE, Confidence.CERTAIN, "No action needed."),
    "chunks.missing": (Severity.CRITICAL, Confidence.CERTAIN, _MISSING_PART),
    "chunks.unexpected": (Severity.CRITICAL, Confidence.CERTAIN, _COMPROMISED_COPY),
    "chunks.count_changed": (Severity.CRITICAL, Confidence.CERTAIN, _COMPROMISED_COPY),
    "manifest.intact": (Severity.NONE, Confidence.CERTAIN, "No action needed."),
    "manifest.tampered": (Severity.HIGH, Confidence.CERTAIN, _RECORD_TAMPERED),
    "manifest.hash_disagrees": (Severity.HIGH, Confidence.CERTAIN, _RECORD_TAMPERED),
    "manifest.missing": (Severity.HIGH, Confidence.CERTAIN, _RECORD_TAMPERED),
    # Chains
    "custody.chain_intact": (Severity.NONE, Confidence.CERTAIN, "No action needed."),
    "custody.chain_broken": (Severity.HIGH, Confidence.CERTAIN, _CHAIN_BROKEN),
    "custody.event_altered": (Severity.HIGH, Confidence.CERTAIN, _CHAIN_BROKEN),
    "notes.intact": (Severity.NONE, Confidence.CERTAIN, "No action needed."),
    "note.chain_broken": (Severity.HIGH, Confidence.CERTAIN, _CHAIN_BROKEN),
    "note.content_tampered": (Severity.HIGH, Confidence.CERTAIN, _CHAIN_BROKEN),
    "note.seal_invalid": (Severity.HIGH, Confidence.CERTAIN, _CHAIN_BROKEN),
    # Intake rejections
    "file.signature_mismatch": (Severity.MEDIUM, Confidence.HIGH, _WRONG_CONTENT),
    "file.type_mismatch": (Severity.MEDIUM, Confidence.HIGH, _WRONG_CONTENT),
    "file.binary_as_text": (Severity.MEDIUM, Confidence.HIGH, _WRONG_CONTENT),
    "file.type_not_allowed": (Severity.LOW, Confidence.CERTAIN, _POLICY_REJECTED),
    "file.too_large": (Severity.LOW, Confidence.CERTAIN, _POLICY_REJECTED),
    "file.empty": (Severity.LOW, Confidence.CERTAIN, "The file is empty. Check that the right file was chosen."),
    "file.name_path": (Severity.LOW, Confidence.CERTAIN, _BAD_NAME),
    "file.name_characters": (Severity.LOW, Confidence.CERTAIN, _BAD_NAME),
    "file.name_length": (Severity.LOW, Confidence.CERTAIN, _BAD_NAME),
    "upload.chunk_count_mismatch": (Severity.LOW, Confidence.CERTAIN, _BAD_UPLOAD),
    "upload.chunk_too_large": (Severity.LOW, Confidence.CERTAIN, _BAD_UPLOAD),
    "evidence.size_mismatch": (Severity.LOW, Confidence.CERTAIN, _BAD_UPLOAD),
    # Evidence that has not been verified yet
    "evidence.uploading": (
        Severity.NONE,
        Confidence.CERTAIN,
        "Finish uploading every chunk, then seal the item.",
    ),
    "evidence.not_verified": (
        Severity.NONE,
        Confidence.CERTAIN,
        "Sealed but not verified yet. Run a verification to confirm the stored file still matches its seal.",
    ),
}

KNOWN_RULES = frozenset(_TABLE)


def assess(rule: str) -> Assessment:
    """The fixed assessment for a rule. Unknown rules are flagged for human review."""
    entry = _TABLE.get(rule)
    if entry is None:
        return Assessment(
            rule,
            Severity.MEDIUM,
            Confidence.LOW,
            "This result has no standard response. Read the reason shown and review the audit log.",
        )
    severity, confidence, action = entry
    return Assessment(rule, severity, confidence, action)


def assess_evidence(status: str, rejection_rule: str | None, last_rule: str | None) -> Assessment:
    """The current assessment of one evidence item, for the dashboard.

    The latest verification decides for sealed items; rejected items are judged by
    the rule that rejected them; anything else is still being taken in.
    """
    if status == "rejected":
        return assess(rejection_rule or "evidence.rejected")
    if status == "sealed":
        return assess(last_rule or "evidence.not_verified")
    return assess("evidence.uploading")


def worst(assessments: list[Assessment]) -> Assessment | None:
    """The most severe assessment in a list, or None for an empty list."""
    return max(assessments, key=lambda a: SEVERITY_ORDER[a.severity], default=None)
