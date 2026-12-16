"""Bộ Giới hạn Tần suất Yêu cầu (Sliding-Window Rate Limiter — Cấp 9 Production Hardening)."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque


class SlidingWindowRateLimiter:
    def __init__(self, max_requests: int = 180, window_seconds: int = 60, max_keys: int = 10_000) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.max_keys = max_keys
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._ops = 0

    def _prune_locked(self, cutoff: float) -> None:
        stale = [k for k, dq in self._hits.items() if not dq or dq[-1] <= cutoff]
        for k in stale:
            del self._hits[k]
        # Nếu vẫn vượt quá ngưỡng bộ nhớ tối đa (chống flood IP giả trên 512MB RAM), bỏ các key cũ nhất
        if len(self._hits) > self.max_keys:
            overflow = len(self._hits) - self.max_keys
            oldest = sorted(
                self._hits.items(),
                key=lambda item: item[1][-1] if item[1] else 0.0,
            )[:overflow]
            for k, _ in oldest:
                self._hits.pop(k, None)

    def check(self, client_key: str) -> tuple[bool, int, int]:
        """Trả về `(allowed, remaining, reset_seconds)`."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            self._ops += 1
            if self._ops % 250 == 0 or len(self._hits) >= self.max_keys:
                self._prune_locked(cutoff)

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
            self._ops = 0


api_rate_limiter = SlidingWindowRateLimiter(max_requests=240, window_seconds=60)
