"""
Cấp 40 (🛡️) — Bản tin Cảnh báo Chính thống Có Dẫn nguồn (Official Security Bulletins):
- Cung cấp bản tin cảnh báo thủ đoạn lừa đảo mới nhất tại Việt Nam kèm nguồn xác thực
  từ cơ quan chức năng (Bộ Công an, Cục An toàn Thông tin / khonggianmang.vn, VNCERT/CC, NHNN, Tổng cục Thuế).
"""

from __future__ import annotations

import json
from typing import Any

from app.core.config import settings


def get_official_bulletins(*, category: str = "", limit: int = 20) -> dict[str, Any]:
    path = settings.data_dir / "official_bulletins.json"
    if not path.exists():
        return {"updated_at": "", "total": 0, "bulletins": []}
    raw = json.loads(path.read_text(encoding="utf-8"))
    items = list(raw.get("bulletins", []))
    cat = (category or "").strip().lower()
    if cat:
        items = [b for b in items if str(b.get("category", "")).lower() == cat]
    return {
        "updated_at": str(raw.get("updated_at") or ""),
        "update_cadence": str(raw.get("update_cadence") or "Hằng tuần"),
        "total": len(items),
        "bulletins": items[: max(1, min(50, int(limit)))],
    }
