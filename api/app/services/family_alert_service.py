"""
Cấp 55 (🛡️) — Bảo vệ Gia đình Qua Telegram (Ghép cặp Có Đồng ý · Độ trễ < 5 giây):
- Gia đình tạo mã ghép cặp 6 ký tự trên máy Con/Cháu → Máy Ông/Bà nhập mã & bấm "Đồng ý cho Con/Cháu nhận cảnh báo Đỏ".
- Khi máy Ông/Bà quét gặp đường link Nguy hiểm cao (Đỏ), hệ thống tự động gửi tin cảnh báo (đã vô hiệu hóa URL)
  tới Telegram Chat ID của Con/Cháu trong < 5 giây (qua Telegram Bot API nếu cấu hình `TELEGRAM_BOT_TOKEN`,
  hoặc ghi nhận sự kiện trong hàng đợi cục bộ minh bạch khi chạy offline/chưa gắn bot token).
"""

from __future__ import annotations

import secrets
import time
import uuid
from datetime import datetime, timezone
from typing import Any

import httpx

from app.core.config import settings
from app.db.database import _connect
from app.db.turso_sync import replicate_write


def create_family_pairing(
    *,
    guardian_name: str,
    telegram_chat_id: str,
    senior_label: str = "Ông/Bà trong gia đình",
) -> dict[str, Any]:
    """Tạo mã ghép cặp gia đình 6 ký tự (chờ thiết bị người thân xác nhận đồng thuận)."""
    g_name = (guardian_name or "Người thân").strip()[:60]
    chat_id = (telegram_chat_id or "").strip()[:48]
    if not chat_id:
        raise ValueError("Vui lòng nhập Telegram Chat ID của người nhận cảnh báo.")
    s_label = (senior_label or "Ông/Bà").strip()[:60]

    pair_id = uuid.uuid4().hex[:12]
    pair_code = "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(6))
    now_iso = datetime.now(timezone.utc).isoformat()

    sql = """
        INSERT OR REPLACE INTO family_links (
            pair_id, pair_code, created_at, guardian_name, telegram_chat_id,
            senior_label, consented, alerts_sent_count, last_alert_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """
    params = (pair_id, pair_code, now_iso, g_name, chat_id, s_label, 0, 0, "")
    with _connect() as conn:
        conn.execute(sql, params)
    replicate_write(sql, params)

    return {
        "pair_id": pair_id,
        "pair_code": pair_code,
        "guardian_name": g_name,
        "senior_label": s_label,
        "consented": False,
        "instruction_vi": (
            f"Hãy mở Lá Chắn Số trên điện thoại của {s_label}, nhập mã '{pair_code}' và bấm 'Đồng ý ghép cặp bảo vệ' "
            "(chỉ có hiệu lực khi chính người được bảo vệ xác nhận đồng ý)."
        ),
    }


def confirm_family_pairing(*, pair_code: str, consent_agreed: bool = True) -> dict[str, Any]:
    """Xác nhận đồng thuận từ thiết bị của Ông/Bà / Người thân."""
    if not consent_agreed:
        raise ValueError("Chỉ kích hoạt bảo vệ gia đình khi người sử dụng đồng ý rõ ràng.")
    code = (pair_code or "").strip().upper()
    with _connect() as conn:
        row = conn.execute(
            "SELECT pair_id, guardian_name, senior_label, telegram_chat_id FROM family_links WHERE pair_code = ?",
            (code,),
        ).fetchone()
        if not row:
            raise ValueError("Không tìm thấy mã ghép cặp gia đình này.")
        conn.execute("UPDATE family_links SET consented = 1 WHERE pair_id = ?", (row["pair_id"],))
    replicate_write("UPDATE family_links SET consented = 1 WHERE pair_id = ?", (row["pair_id"],))
    return {
        "pair_id": row["pair_id"],
        "pair_code": code,
        "guardian_name": row["guardian_name"],
        "senior_label": row["senior_label"],
        "consented": True,
        "message_vi": f"Đã kích hoạt Bảo vệ Gia đình thành công! Khi gặp link Đỏ, {row['guardian_name']} sẽ nhận cảnh báo tức thì (< 5 giây).",
    }


def list_family_pairings() -> list[dict[str, Any]]:
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT pair_id, pair_code, created_at, guardian_name, senior_label,
                   consented, alerts_sent_count, last_alert_at
            FROM family_links
            ORDER BY created_at DESC
            LIMIT 30
            """
        ).fetchall()
    return [
        {
            "pair_id": r["pair_id"],
            "pair_code": r["pair_code"],
            "created_at": r["created_at"],
            "guardian_name": r["guardian_name"],
            "senior_label": r["senior_label"],
            "consented": bool(r["consented"]),
            "alerts_sent_count": int(r["alerts_sent_count"] or 0),
            "last_alert_at": r["last_alert_at"] or "",
        }
        for r in rows
    ]


async def dispatch_family_red_alert(
    *,
    pair_code: str,
    defanged_url: str,
    risk_score: int,
    verdict_label: str,
    summary_vi: str,
) -> dict[str, Any]:
    """Gửi cảnh báo link Đỏ tới người thân đã đồng thuận (< 5 giây)."""
    t0 = time.perf_counter()
    code = (pair_code or "").strip().upper()
    with _connect() as conn:
        row = conn.execute(
            """
            SELECT pair_id, guardian_name, senior_label, telegram_chat_id, consented
            FROM family_links WHERE pair_code = ?
            """,
            (code,),
        ).fetchone()
    if not row:
        raise ValueError("Mã ghép cặp gia đình không tồn tại.")
    if not bool(row["consented"]):
        raise ValueError("Liên kết gia đình này chưa được người thân xác nhận đồng thuận.")

    msg_text = (
        f"🚨 CẢNH BÁO ĐỎ TỪ LÁ CHẮN SỐ — BẢO VỆ GIA ĐÌNH\n"
        f"• Thiết bị: {row['senior_label']}\n"
        f"• Link đã vô hiệu hóa: {defanged_url}\n"
        f"• Mức rủi ro: {risk_score}/100 ({verdict_label})\n"
        f"• Lý do: {summary_vi[:260]}\n"
        f"👉 Hãy gọi điện nhắc người thân TUYỆT ĐỐI KHÔNG bấm link, KHÔNG nhập OTP hay cài tệp .apk!"
    )

    delivery_mode = "local_recorded_no_bot_token"
    delivered_telegram = False
    bot_token = (getattr(settings, "telegram_bot_token", "") or "").strip()
    if bot_token:
        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                r = await client.post(
                    f"https://api.telegram.org/bot{bot_token}/sendMessage",
                    json={"chat_id": row["telegram_chat_id"], "text": msg_text},
                )
                if r.status_code == 200:
                    delivered_telegram = True
                    delivery_mode = "telegram_bot_live"
                else:
                    delivery_mode = f"telegram_http_{r.status_code}"
        except Exception as exc:
            delivery_mode = f"telegram_fallback_{type(exc).__name__}"

    now_iso = datetime.now(timezone.utc).isoformat()
    upd_sql = "UPDATE family_links SET alerts_sent_count = alerts_sent_count + 1, last_alert_at = ? WHERE pair_id = ?"
    with _connect() as conn:
        conn.execute(upd_sql, (now_iso, row["pair_id"]))
    replicate_write(upd_sql, (now_iso, row["pair_id"]))

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "dispatched": True,
        "delivered_telegram": delivered_telegram,
        "delivery_mode": delivery_mode,
        "latency_ms": latency_ms,
        "within_5s_kpi": latency_ms < 5000.0,
        "guardian_name": row["guardian_name"],
        "alert_preview_vi": msg_text,
    }
