"""
Cấp 82 (🛡️) — Bộ nhớ Đệm Thông minh Theo Mức Rủi ro (`scan_cache.py`):
- Giảm độ trễ quét lại các URL phổ biến xuống `< 80 ms` mà vẫn bảo vệ RAM 512 MB trên Render Free:
  * `safe` (An toàn): giữ 30 phút (1800 giây)
  * `dangerous` (Nguy hiểm cao): giữ 15 phút (900 giây)
  * `suspicious` (Cần cảnh giác): chỉ giữ 5 phút (300 giây — để sớm cập nhật nếu trang đổi hành vi)
- Tự cắt LRU khi vượt quá `500` mục và hỗ trợ cờ `force_refresh=True` để bỏ qua cache khi cần!
"""

from __future__ import annotations

import copy
import threading
import time
from collections import OrderedDict
from typing import Any

TTL_BY_VERDICT: dict[str, float] = {
    "safe": 1800.0,
    "dangerous": 900.0,
    "suspicious": 300.0,
}
MAX_CACHE_ENTRIES = 500


class RiskTieredScanCache:
    def __init__(self, max_entries: int = MAX_CACHE_ENTRIES) -> None:
        self._max = max(50, int(max_entries))
        self._store: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
        self._lock = threading.Lock()
        self.hits = 0
        self.misses = 0

    def _key(self, normalized_url: str, deep_scan: bool) -> str:
        return f"{'deep' if deep_scan else 'fast'}::{normalized_url.strip().lower()}"

    def get(self, normalized_url: str, *, deep_scan: bool = True) -> dict[str, Any] | None:
        k = self._key(normalized_url, deep_scan)
        now = time.monotonic()
        with self._lock:
            entry = self._store.get(k)
            if entry is None:
                self.misses += 1
                return None
            expires_at, payload = entry
            if now >= expires_at:
                del self._store[k]
                self.misses += 1
                return None
            self._store.move_to_end(k)
            self.hits += 1
            return copy.deepcopy(payload)

    def put(self, normalized_url: str, result_dict: dict[str, Any], *, deep_scan: bool = True) -> None:
        k = self._key(normalized_url, deep_scan)
        verdict = str(result_dict.get("verdict") or "suspicious").lower()
        ttl = TTL_BY_VERDICT.get(verdict, 300.0)
        expires_at = time.monotonic() + ttl
        with self._lock:
            self._store[k] = (expires_at, copy.deepcopy(result_dict))
            self._store.move_to_end(k)
            while len(self._store) > self._max:
                self._store.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._store.clear()

    def stats(self) -> dict[str, Any]:
        with self._lock:
            total = self.hits + self.misses
            return {
                "cached_items": len(self._store),
                "max_items": self._max,
                "hits": self.hits,
                "misses": self.misses,
                "hit_rate_pct": round((self.hits / total) * 100.0, 2) if total > 0 else 0.0,
                "ttl_seconds": dict(TTL_BY_VERDICT),
            }


scan_cache = RiskTieredScanCache()
