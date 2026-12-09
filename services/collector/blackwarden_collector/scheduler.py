"""Session-safe per-target scheduler with concurrency=1, pacing, and circuit breakers.

Protects fragile embedded ARM BMCs (which typically support only 4-16 concurrent
sessions) from self-inflicted DoS during fleet assessments.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import TypeVar

T = TypeVar("T")


class CircuitBreakerOpenError(RuntimeError):
    """Raised when a target BMC has tripped its failure circuit breaker."""


@dataclass
class _TargetCircuitState:
    consecutive_failures: int = 0
    open_until_monotonic: float = 0.0
    last_completed_monotonic: float = 0.0


class SessionSafeScheduler:
    """Coordinates async BMC assessment jobs with strict per-target concurrency = 1."""

    def __init__(
        self,
        *,
        max_concurrent_targets: int = 4,
        per_target_min_delay_seconds: float = 0.1,
        failure_threshold: int = 3,
        cooldown_seconds: float = 60.0,
    ) -> None:
        self._global_sem = asyncio.Semaphore(max_concurrent_targets)
        self._target_locks: dict[str, asyncio.Lock] = {}
        self._circuits: dict[str, _TargetCircuitState] = {}
        self._per_target_min_delay = per_target_min_delay_seconds
        self._failure_threshold = failure_threshold
        self._cooldown_seconds = cooldown_seconds

    def _get_lock(self, target_key: str) -> asyncio.Lock:
        lock = self._target_locks.get(target_key)
        if lock is None:
            lock = asyncio.Lock()
            self._target_locks[target_key] = lock
        return lock

    def _get_circuit(self, target_key: str) -> _TargetCircuitState:
        state = self._circuits.get(target_key)
        if state is None:
            state = _TargetCircuitState()
            self._circuits[target_key] = state
        return state

    def is_circuit_open(self, target_key: str) -> bool:
        """Return True if target is currently cooling down after repeated failures."""
        state = self._get_circuit(target_key)
        return time.monotonic() < state.open_until_monotonic

    async def run_for_target(
        self,
        target_key: str,
        fn: Callable[[], Awaitable[T]],
    ) -> T:
        """Execute `fn` under a global fleet semaphore and per-target exclusive lock."""
        lock = self._get_lock(target_key)
        circuit = self._get_circuit(target_key)

        async with lock:
            now = time.monotonic()
            if now < circuit.open_until_monotonic:
                remaining = circuit.open_until_monotonic - now
                raise CircuitBreakerOpenError(
                    f"Circuit breaker open for {target_key} ({remaining:.1f}s remaining)"
                )

            if circuit.last_completed_monotonic > 0 and self._per_target_min_delay > 0:
                elapsed = now - circuit.last_completed_monotonic
                if elapsed < self._per_target_min_delay:
                    await asyncio.sleep(self._per_target_min_delay - elapsed)

            async with self._global_sem:
                try:
                    result = await fn()
                except Exception:
                    circuit.consecutive_failures += 1
                    circuit.last_completed_monotonic = time.monotonic()
                    if circuit.consecutive_failures >= self._failure_threshold:
                        circuit.open_until_monotonic = time.monotonic() + self._cooldown_seconds
                    raise
                else:
                    circuit.consecutive_failures = 0
                    circuit.open_until_monotonic = 0.0
                    circuit.last_completed_monotonic = time.monotonic()
                    return result
