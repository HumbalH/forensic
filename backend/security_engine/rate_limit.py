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
