"""In-process login throttling (per key, sliding window). Enough for a single API process;
put a shared limiter (e.g. at the reverse proxy) in front of multi-process deployments."""

from __future__ import annotations

import time
from collections import deque
from collections.abc import Callable

__all__ = ["LoginThrottle"]


class LoginThrottle:
    def __init__(
        self,
        attempts: int,
        window_seconds: float = 60.0,
        *,
        clock: Callable[[], float] = time.monotonic,
        max_keys: int = 10_000,
    ) -> None:
        self._attempts = attempts
        self._window = window_seconds
        self._clock = clock
        self._max_keys = max_keys
        self._hits: dict[str, deque[float]] = {}

    def _prune(self, key: str, now: float) -> deque[float]:
        hits = self._hits.setdefault(key, deque())
        while hits and now - hits[0] >= self._window:
            hits.popleft()
        return hits

    def retry_after(self, key: str) -> float:
        """Seconds until ``key`` may try again (0 when allowed now)."""
        now = self._clock()
        hits = self._prune(key, now)
        if len(hits) < self._attempts:
            return 0.0
        return max(0.0, self._window - (now - hits[0]))

    def record_failure(self, key: str) -> None:
        if len(self._hits) >= self._max_keys and key not in self._hits:
            self._hits.clear()  # bounded memory under a flood of distinct keys
        self._prune(key, self._clock()).append(self._clock())

    def reset(self, key: str) -> None:
        self._hits.pop(key, None)
