"""RateLimiter: request frequency, concurrency and per-campaign budget for each target.

* Token bucket per target (``requests_per_second``, ``burst``). A request that
  would have to wait longer than ``max_wait_s`` is refused
  (``RATE-LIMIT-EXCEEDED``) rather than queued indefinitely.
* At most ``max_concurrency`` requests in flight per target
  (``RATE-CONCURRENCY-EXCEEDED``).
* At most ``max_requests_per_campaign`` requests per (target, scan)
  (``RATE-BUDGET-EXHAUSTED``), whatever the caller asks for.

The clock and sleep function are injectable, so limits are tested
deterministically.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass

from aisec_worker.enforcement.errors import RateLimitExceeded
from aisec_worker.enforcement.targets import TargetRegistry


@dataclass
class _Bucket:
    tokens: float
    updated: float


class RateLimiter:
    def __init__(
        self,
        registry: TargetRegistry,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        max_wait_s: float = 5.0,
    ) -> None:
        self.registry = registry
        self.clock = clock
        self.sleep = sleep
        self.max_wait_s = max_wait_s
        self._lock = threading.Lock()
        self._buckets: dict[str, _Bucket] = {}
        self._in_flight: dict[str, int] = {}
        self._used: dict[tuple[str, str], int] = {}

    def used(self, target_id: str, scan_id: str) -> int:
        with self._lock:
            return self._used.get((target_id, scan_id), 0)

    def remaining(self, target_id: str, scan_id: str) -> int:
        target = self.registry.get(target_id)
        return max(0, target.max_requests_per_campaign - self.used(target_id, scan_id))

    @contextmanager
    def acquire(self, target_id: str, scan_id: str, *, block: bool = True) -> Iterator[None]:
        """Hold one request slot. Raises ``RateLimitExceeded`` instead of exceeding a limit."""
        target = self.registry.get(target_id)
        wait = 0.0
        with self._lock:
            key = (target_id, scan_id)
            if self._used.get(key, 0) >= target.max_requests_per_campaign:
                raise RateLimitExceeded(
                    "RATE-BUDGET-EXHAUSTED",
                    f"campaign budget of {target.max_requests_per_campaign} requests is used up",
                )
            if self._in_flight.get(target_id, 0) >= target.max_concurrency:
                raise RateLimitExceeded(
                    "RATE-CONCURRENCY-EXCEEDED",
                    f"at most {target.max_concurrency} concurrent requests to {target_id}",
                )
            now = self.clock()
            bucket = self._buckets.setdefault(target_id, _Bucket(float(target.burst), now))
            bucket.tokens = min(
                float(target.burst),
                bucket.tokens + (now - bucket.updated) * target.requests_per_second,
            )
            bucket.updated = now
            if bucket.tokens < 1.0:
                wait = (1.0 - bucket.tokens) / target.requests_per_second
                if not block or wait > self.max_wait_s:
                    raise RateLimitExceeded(
                        "RATE-LIMIT-EXCEEDED",
                        f"{target_id} allows {target.requests_per_second} requests/s "
                        f"(burst {target.burst})",
                    )
            bucket.tokens -= 1.0  # reserve (may go negative: the wait below pays it back)
            self._used[key] = self._used.get(key, 0) + 1
            self._in_flight[target_id] = self._in_flight.get(target_id, 0) + 1
        try:
            if wait > 0:
                self.sleep(wait)
            yield
        finally:
            with self._lock:
                self._in_flight[target_id] -= 1
