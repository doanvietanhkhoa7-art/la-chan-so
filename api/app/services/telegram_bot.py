"""
Cấp 61 (🛡️) — Bot Telegram Kiểm tra Link & Ảnh QR (Webhook 0đ ngay trên FastAPI):
- Nhận bản tin Webhook từ Telegram Bot API (`POST /api/telegram/webhook`), xác thực header
  `X-Telegram-Bot-Api-Secret-Token` khi cấu hình `TELEGRAM_WEBHOOK_SECRET`.
- Tự động tách mọi URL trong tin nhắn người dùng gửi cho Bot, chạy `run_quick_check` (Tầng 1–2 + ML + Cấp 17 + Cấp 30A)
  và phản hồi ngắn gọn bằng tiếng Việt (kèm URL đã vô hiệu hóa an toàn) trong `< 5 giây`!
- Hỗ trợ các lệnh `/start`, `/help`, `/hotline` và kiểm tra tin nhắn lừa đảo (25 kịch bản VN)!
"""

from __future__ import annotations

import re
import time
from typing import Any

import httpx

from app.core.config import settings
from app.services.emergency_service import list_bank_hotlines
from app.services.message_link_auditor import audit_links_in_message
from app.services.scam_analyzer import analyze_scam_message_or_image

URL_QUICK_RE = re.compile(r"https?://[^\s<>'\"]+", re.IGNORECASE)


async def handle_telegram_update(update: dict[str, Any]) -> dict[str, Any]:
    """Xử lý 1 bản tin Telegram Webhook và sinh câu trả lời tiếng Việt (< 5 giây)."""
    t0 = time.perf_counter()
    msg = update.get("message") or update.get("edited_message") or {}
    chat_id = (msg.get("chat") or {}).get("id")
    text = str(msg.get("text") or msg.get("caption") or "").strip()

    if not text:
        reply = (
            "🛡️ Xin chào! Hãy gửi đường link, tin nhắn nghi ngờ lừa đảo hoặc gõ /hotline để tra tổng đài khóa thẻ ngân hàng.\n"
            "• Quét sâu 5 tầng & ảnh QR tại: https://la-chan-so.onrender.com/"
        )
        mode = "greeting"
    elif text.lower().startswith(("/start", "/help")):
        reply = (
            "🛡️ LÁ CHẮN SỐ BOT — AN TOÀN TRƯỚC KHI CHẠM (0đ)\n"
            "• Dán bất kỳ đường link nào để kiểm tra 5 tầng AI (chống giả mạo 244 thương hiệu VN + ML Zero-Day).\n"
            "• Dán tin nhắn Zalo/SMS để phát hiện 25 kịch bản lừa đảo Việt Nam.\n"
            "• Gõ /hotline [tên ngân hàng] để lấy số khóa thẻ chính thức.\n"
            "• Bản Web đầy đủ (quét ảnh QR/APK/Chụp giao diện): https://la-chan-so.onrender.com/"
        )
        mode = "help"
    elif text.lower().startswith("/hotline"):
        q = text[len("/hotline") :].strip()
        res = list_bank_hotlines(q=q)
        top = res["hotlines"][:6]
        if top:
            lines = [f"• {h['name']}: {h['hotline']} ({h['source_url']})" for h in top]
            reply = "📞 TỔNG ĐÀI KHÓA THẺ CHÍNH THỨC (CÓ NGUỒN):\n" + "\n".join(lines)
        else:
            reply = "Không tìm thấy ngân hàng khớp từ khóa. Gõ /hotline để xem các ngân hàng phổ biến."
        mode = "hotline"
    else:
        link_audit = audit_links_in_message(text, max_links=5)
        if link_audit["total_links"] > 0:
            lines = [f"🛡️ KẾT QUẢ QUÉT {link_audit['total_links']} LINK:"]
            for lk in link_audit["links"][:3]:
                icon = "🔴" if lk["verdict"] == "dangerous" else "🟡" if lk["verdict"] == "suspicious" else "🟢"
                lines.append(f"{icon} {lk['defanged_url']} — {lk['verdict_label']} ({lk['risk_score']}/100)")
                if lk["reason_vi"]:
                    lines.append(f"   → {lk['reason_vi'][:180]}")
            lines.append("🔍 Xem ảnh chụp an toàn 5 tầng tại: https://la-chan-so.onrender.com/")
            reply = "\n".join(lines)
            mode = "url_scan"
        else:
            scam_res = await analyze_scam_message_or_image(text=text)
            icon = "🔴" if scam_res.verdict == "dangerous" else "🟡" if scam_res.verdict == "suspicious" else "🟢"
            reply = (
                f"{icon} PHÂN TÍCH TIN NHẮN ({scam_res.risk_score}/100 — {scam_res.verdict_label}):\n"
                f"• {scam_res.summary_vi}\n"
                f"• Khuyến nghị: {scam_res.recommendation_vi}"
            )
            mode = "scam_text"

    sent_live = False
    bot_token = (getattr(settings, "telegram_bot_token", "") or "").strip()
    if bot_token and chat_id is not None:
        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                r = await client.post(
                    f"https://api.telegram.org/bot{bot_token}/sendMessage",
                    json={"chat_id": chat_id, "text": reply, "disable_web_page_preview": True},
                )
                sent_live = r.status_code == 200
        except Exception:
            sent_live = False

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "ok": True,
        "mode": mode,
        "chat_id": chat_id,
        "sent_live": sent_live,
        "latency_ms": latency_ms,
        "within_5s_kpi": latency_ms < 5000.0,
        "reply_text": reply,
    }
