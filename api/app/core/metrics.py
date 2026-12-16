"""Bộ theo dõi chỉ số vận hành thời gian thực (Production Observability Metrics — Cấp 9)."""

from __future__ import annotations

import threading
import time
from collections import deque
from typing import Any


class RuntimeMetrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.started_at = time.time()
        self.requests_total = 0
        self.scans_total = 0
        self.quick_checks_total = 0
        self.qr_scans_total = 0
        self.scam_analyses_total = 0
        self.file_audits_total = 0
        self.ssrf_blocked_total = 0
        self.rate_limited_total = 0
        self._latencies_ms: deque[float] = deque(maxlen=500)

    def record_request(self, elapsed_ms: float) -> None:
        with self._lock:
            self.requests_total += 1
            self._latencies_ms.append(round(elapsed_ms, 2))

    def inc(self, field: str) -> None:
        with self._lock:
            if hasattr(self, field):
                setattr(self, field, getattr(self, field) + 1)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            lats = sorted(self._latencies_ms)
            n = len(lats)
            p50 = lats[int(0.50 * (n - 1))] if n else 0.0
            p95 = lats[int(0.95 * (n - 1))] if n else 0.0
            avg = round(sum(lats) / n, 2) if n else 0.0
            return {
                "uptime_seconds": round(time.time() - self.started_at, 1),
                "requests_total": self.requests_total,
                "scans_total": self.scans_total,
                "quick_checks_total": self.quick_checks_total,
                "qr_scans_total": self.qr_scans_total,
                "scam_analyses_total": self.scam_analyses_total,
                "file_audits_total": self.file_audits_total,
                "ssrf_blocked_total": self.ssrf_blocked_total,
                "rate_limited_total": self.rate_limited_total,
                "latency_ms": {"avg": avg, "p50": p50, "p95": p95, "samples": n},
            }


metrics = RuntimeMetrics()
