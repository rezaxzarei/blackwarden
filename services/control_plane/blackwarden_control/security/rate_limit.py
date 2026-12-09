"""Sliding-window rate limiter protecting Control Plane API & ingestion endpoints."""

from __future__ import annotations

import time
from collections import deque


class RateLimitExceededError(RuntimeError):
    """Raised when a caller exceeds its configured sliding-window request quota."""


class SlidingWindowRateLimiter:
    """Thread-safe/async-safe per-key sliding-window rate limiter."""

    def __init__(self, *, max_requests: int = 120, window_seconds: float = 60.0) -> None:
        if max_requests < 1:
            raise ValueError("max_requests must be >= 1")
        self._max_requests = max_requests
        self._window_seconds = window_seconds
        self._buckets: dict[str, deque[float]] = {}

    def check_and_record(self, key: str) -> int:
        """Record a request for `key` and return remaining quota, or raise if exceeded."""
        now = time.monotonic()
        cutoff = now - self._window_seconds
        bucket = self._buckets.setdefault(key, deque())
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= self._max_requests:
            raise RateLimitExceededError(
                f"Rate limit exceeded for '{key}' ({self._max_requests} req/{self._window_seconds:.0f}s)"
            )
        bucket.append(now)
        return self._max_requests - len(bucket)
