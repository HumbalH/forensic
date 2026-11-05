"""Shared result type, so every check explains itself the same way."""

from dataclasses import dataclass


@dataclass(frozen=True)
class CheckResult:
    """The outcome of one check: what happened, which rule decided, and why."""

    ok: bool
    rule: str
    reason: str
