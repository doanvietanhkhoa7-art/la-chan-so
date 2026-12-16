"""
Cấp 37 (⭐ LÕI THI) — Nút Phản hồi Kết quả (👍 Đúng / 👎 Sai) Đo Độ chính xác Thực tế (H1):
- Người dùng đánh giá 1 chạm sau mỗi lượt quét link để đo độ chính xác thực tế ngoài đời thực
  và gom mẫu lỗi (FP/FN) về CSDL bền vững Turso phục vụ tinh chỉnh mô hình.
- Mục tiêu KPI ViSEF: thu thập ≥ 300 lượt phản hồi thực tế với độ chính xác thực địa cao.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from app.db.database import _connect
from app.db.turso_sync import replicate_write

FEEDBACK_KPI_TARGET = 300


def submit_scan_feedback(
    *,
    scan_id: str,
    is_accurate: bool,
    predicted_verdict: str = "unknown",
    reported_expected_verdict: str = "",
    note: str = "",
) -> dict[str, Any]:
    """Lưu phản hồi 👍/👎 ẩn danh của người dùng gắn với scan_id và đồng bộ lên Turso."""
    clean_scan_id = (scan_id or "").strip()[:64]
    if not clean_scan_id:
        raise ValueError("Thiếu mã lượt quét (scan_id).")

    # Nếu chưa truyền predicted_verdict, tự đối chiếu bảng scans để tăng độ chuẩn xác thống kê
    resolved_verdict = (predicted_verdict or "unknown").strip().lower()
    if resolved_verdict not in ("safe", "suspicious", "dangerous"):
        resolved_verdict = "unknown"

    defanged_url = ""
    with _connect() as conn:
        row = conn.execute(
            "SELECT verdict, defanged_final_url FROM scans WHERE scan_id = ?",
            (clean_scan_id,),
        ).fetchone()
        if row:
            if resolved_verdict == "unknown":
                resolved_verdict = str(row["verdict"] or "unknown")
            defanged_url = str(row["defanged_final_url"] or "")

    feedback_id = uuid.uuid4().hex[:12]
    now_iso = datetime.now(timezone.utc).isoformat()
    clean_expected = (reported_expected_verdict or "").strip().lower()
    if clean_expected not in ("safe", "suspicious", "dangerous", ""):
        clean_expected = ""
    clean_note = (note or "").strip()[:400]
    acc_int = 1 if is_accurate else 0

    sql = """
        INSERT OR REPLACE INTO scan_feedback (
            feedback_id, created_at, scan_id, defanged_url,
            predicted_verdict, is_accurate, reported_expected_verdict, note
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """
    params = (
        feedback_id,
        now_iso,
        clean_scan_id,
        defanged_url,
        resolved_verdict,
        acc_int,
        clean_expected,
        clean_note,
    )
    with _connect() as conn:
        conn.execute(sql, params)
    replicate_write(sql, params)

    return {
        "recorded": True,
        "feedback_id": feedback_id,
        "created_at": now_iso,
        "scan_id": clean_scan_id,
        "predicted_verdict": resolved_verdict,
        "is_accurate": bool(is_accurate),
        "message_vi": (
            "Cảm ơn bạn! Phản hồi 👍 đã giúp xác nhận độ chính xác thực tế của Lá Chắn Số."
            if is_accurate
            else "Cảm ơn bạn! Mẫu 👎 đã được ghi nhận vào hàng đợi rà soát để cải thiện độ chính xác mô hình."
        ),
    }


def get_feedback_stats() -> dict[str, Any]:
    """Tổng hợp thống kê độ chính xác thực tế (H1) từ phản hồi người dùng."""
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT feedback_id, created_at, scan_id, defanged_url,
                   predicted_verdict, is_accurate, reported_expected_verdict, note
            FROM scan_feedback
            ORDER BY created_at DESC
            """
        ).fetchall()

    total = len(rows)
    accurate = sum(1 for r in rows if int(r["is_accurate"]) == 1)
    inaccurate = total - accurate
    accuracy_pct = round((accurate / total) * 100.0, 2) if total > 0 else 0.0

    by_verdict: dict[str, dict[str, Any]] = {}
    for v in ("safe", "suspicious", "dangerous", "unknown"):
        v_rows = [r for r in rows if str(r["predicted_verdict"] or "unknown") == v]
        if v_rows:
            v_acc = sum(1 for r in v_rows if int(r["is_accurate"]) == 1)
            by_verdict[v] = {
                "total": len(v_rows),
                "accurate": v_acc,
                "inaccurate": len(v_rows) - v_acc,
                "accuracy_pct": round((v_acc / len(v_rows)) * 100.0, 2),
            }

    recent_discrepancies = [
        {
            "feedback_id": r["feedback_id"],
            "created_at": r["created_at"],
            "scan_id": r["scan_id"],
            "defanged_url": r["defanged_url"],
            "predicted_verdict": r["predicted_verdict"],
            "reported_expected_verdict": r["reported_expected_verdict"],
            "note": r["note"],
        }
        for r in rows
        if int(r["is_accurate"]) == 0
    ][:10]

    progress_pct = round(min(100.0, (total / FEEDBACK_KPI_TARGET) * 100.0), 1)
    return {
        "total_feedback": total,
        "accurate_count": accurate,
        "inaccurate_count": inaccurate,
        "real_world_accuracy_pct": accuracy_pct,
        "kpi_target": FEEDBACK_KPI_TARGET,
        "kpi_progress_pct": progress_pct,
        "by_verdict": by_verdict,
        "recent_discrepancies": recent_discrepancies,
        "status_vi": (
            f"Đã ghi nhận {total}/{FEEDBACK_KPI_TARGET} phản hồi thực tế — Độ chính xác người dùng xác nhận: {accuracy_pct}%."
            if total > 0
            else f"Sẵn sàng thu thập phản hồi 👍/👎 thực tế (mục tiêu ViSEF: ≥ {FEEDBACK_KPI_TARGET} lượt)."
        ),
    }
