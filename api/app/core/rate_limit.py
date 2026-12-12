"""Bộ Giới hạn Tần suất Yêu cầu (Sliding-Window Rate Limiter — Cấp 9 Production Hardening)."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque


class SlidingWindowRateLimiter:
    def __init__(self, max_requests: int = 180, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, client_key: str) -> tuple[bool, int, int]:
        """Trả về `(allowed, remaining, reset_seconds)`."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            q = self._hits[client_key]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                reset = max(1, int(self.window_seconds - (now - q[0])))
                return False, 0, reset
            q.append(now)
            remaining = max(0, self.max_requests - len(q))
            return True, remaining, self.window_seconds

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


api_rate_limiter = SlidingWindowRateLimiter(max_requests=240, window_seconds=60)
