"""Sliding-window limiter for failed attempts at sensitive actions."""

import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True)
class LimitStatus:
    allowed: bool
    retry_after_seconds: int = 0


class FailureLimiter:
    """Block a key after too many failures inside the window.

    State is held in memory, so it resets when the process restarts and is not
    shared between worker processes.
    """

    def __init__(
        self,
        max_failures: int,
        window_seconds: int,
        clock: Callable[[], float] = time.monotonic,
        max_tracked_keys: int = 10_000,
    ) -> None:
        self._max_failures = max_failures
        self._window = window_seconds
        self._clock = clock
        self._max_tracked_keys = max_tracked_keys
        self._failures: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def status(self, key: str) -> LimitStatus:
        with self._lock:
            now = self._clock()
            failures = self._fresh_failures(key, now)
            if len(failures) < self._max_failures:
                return LimitStatus(True)
            retry_after = failures[0] + self._window - now
            return LimitStatus(False, max(1, int(retry_after) + 1))

    def record_failure(self, key: str) -> None:
        with self._lock:
            now = self._clock()
            failures = self._fresh_failures(key, now)
            if not failures and len(self._failures) >= self._max_tracked_keys:
                self._evict(now)
            failures.append(now)
            self._failures[key] = failures

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)

    def _fresh_failures(self, key: str, now: float) -> deque[float]:
        failures = self._failures.get(key, deque())
        while failures and failures[0] <= now - self._window:
            failures.popleft()
        return failures

    def _evict(self, now: float) -> None:
        """Bound memory: drop expired keys, then the oldest if that was not enough."""
        cutoff = now - self._window
        self._failures = {
            key: failures
            for key, failures in self._failures.items()
            if failures and failures[-1] > cutoff
        }
        while len(self._failures) >= self._max_tracked_keys:
            del self._failures[next(iter(self._failures))]


# Default per-user budgets for sensitive actions, as (requests, window in seconds).
# Generous enough for real work and for scripts/run_evaluations.py, tight enough to
# stop a stolen session or runaway script from hammering one endpoint.
DEFAULT_ACTION_LIMITS: dict[str, tuple[int, int]] = {
    "evidence.intake": (60, 60),
    "evidence.chunk": (1200, 60),
    "evidence.finalize": (60, 60),
    "evidence.verify": (120, 60),
    "custody.transfer": (30, 60),
    "note.seal": (30, 60),
    "report.export": (30, 60),
    "audit.export": (10, 60),
    "audit.verify": (20, 60),
    "case.create": (30, 60),
    "case.member_add": (60, 60),
    "user.create": (20, 60),
    "config.change": (20, 60),
}


@dataclass(frozen=True)
class ActionDecision:
    allowed: bool
    rule: str
    limit: int
    window_seconds: int
    retry_after_seconds: int = 0
    # True only for the first refusal in a burst, so one burst is logged once
    # instead of flooding the audit chain.
    first_refusal: bool = False


class ActionRateLimiter:
    """Count every request to a sensitive action, per user, in a sliding window.

    Unlike FailureLimiter, successful requests count too: the point is to cap how
    fast any one account can repeat an action. In memory, like FailureLimiter.
    """

    def __init__(
        self,
        limits: dict[str, tuple[int, int]],
        clock: Callable[[], float] = time.monotonic,
        max_tracked_keys: int = 10_000,
    ) -> None:
        for action, (count, window) in limits.items():
            if count < 1 or window < 1:
                raise ValueError(f"rate limit for {action} must be at least 1 request per 1 second")
        self._limits = dict(limits)
        self._clock = clock
        self._max_tracked_keys = max_tracked_keys
        self._hits: dict[tuple[str, str], deque[float]] = {}
        self._refused: set[tuple[str, str]] = set()
        self._lock = threading.Lock()

    def limit_for(self, action: str) -> tuple[int, int] | None:
        return self._limits.get(action)

    def hit(self, action: str, subject: str) -> ActionDecision:
        """Record one request and decide whether it may go ahead."""
        limit = self._limits.get(action)
        if limit is None:
            return ActionDecision(True, "rate_limit.not_limited", 0, 0)
        count, window = limit
        key = (action, subject)
        with self._lock:
            now = self._clock()
            hits = self._hits.get(key, deque())
            while hits and hits[0] <= now - window:
                hits.popleft()
            if len(hits) >= count:
                first = key not in self._refused
                self._refused.add(key)
                retry_after = max(1, int(hits[0] + window - now) + 1)
                self._hits[key] = hits
                return ActionDecision(
                    False, "rate_limit.exceeded", count, window, retry_after, first
                )
            if not hits:
                self._refused.discard(key)
                if len(self._hits) >= self._max_tracked_keys:
                    self._evict(now)
            hits.append(now)
            self._hits[key] = hits
            return ActionDecision(True, "rate_limit.within", count, window)

    def _evict(self, now: float) -> None:
        longest = max((w for _, w in self._limits.values()), default=0)
        self._hits = {k: h for k, h in self._hits.items() if h and h[-1] > now - longest}
        while len(self._hits) >= self._max_tracked_keys:
            del self._hits[next(iter(self._hits))]
        self._refused &= set(self._hits)
