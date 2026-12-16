"""
Cấp 67, 73, 75, 78, 79 — Nhóm Dịch vụ Cộng đồng, Minh bạch & Bảo vệ Tổ chức:
- Cấp 67 (🛡️): Watchlist chống giả mạo tên miền Trường học & Shop (nối Radar CT Logs Cấp 11)
- Cấp 73 (🛡️): Radar Sóng Lừa đảo Bùng phát 24 giờ (Z-score theo thương hiệu)
- Cấp 75 (⭐): Cổng Khiếu nại Báo nhầm (False-Positive Dispute Portal) có tự động tái kiểm đa tầng
- Cấp 78 (🛡️): Bảng Minh bạch Tác động (Impact Transparency Dashboard)
- Cấp 79 (➕): Cẩm nang Nhanh Theo Đối tượng (Học sinh, Phụ huynh, Người bán hàng — 5 nguyên tắc vàng mỗi nhóm)
"""

from __future__ import annotations

import math
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

from app.core.security import defang_url, normalize_url
from app.db.database import _connect
from app.db.turso_sync import replicate_write
from app.services.brand_detector import load_brands_registry
from app.services.feedback_service import get_feedback_stats
from app.services.open_api import run_quick_check


# ==================== CẤP 67: WATCHLIST TÊN MIỀN TRƯỜNG HỌC & SHOP ====================


def add_watchlist_domain(
    *,
    domain: str,
    org_name: str,
    contact_channel: str = "",
) -> dict[str, Any]:
    parsed = normalize_url(domain if "://" in domain else f"https://{domain.strip()}")
    reg_domain = parsed.registered_domain.lower()
    if not reg_domain or "." not in reg_domain:
        raise ValueError("Tên miền đưa vào Watchlist không hợp lệ.")

    watch_id = uuid.uuid4().hex[:12]
    now_iso = datetime.now(timezone.utc).isoformat()
    clean_org = (org_name or reg_domain).strip()[:100]
    clean_contact = (contact_channel or "").strip()[:120]
    keyword = reg_domain.split(".")[0]

    sql = """
        INSERT OR REPLACE INTO brand_watchlists (
            watch_id, created_at, domain, keyword, org_name, contact_channel, alerts_matched
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
    """
    params = (watch_id, now_iso, reg_domain, keyword, clean_org, clean_contact, 0)
    with _connect() as conn:
        conn.execute(sql, params)
    replicate_write(sql, params)

    return {
        "watch_id": watch_id,
        "domain": reg_domain,
        "keyword": keyword,
        "org_name": clean_org,
        "created_at": now_iso,
        "message_vi": f"Đã thêm '{reg_domain}' ({clean_org}) vào Watchlist nối trực tiếp Radar CT Logs (Cấp 11) — tự động cảnh báo khi phát hiện tên miền nhái vừa cấp SSL!",
    }


def list_watchlist_domains() -> list[dict[str, Any]]:
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT watch_id, created_at, domain, keyword, org_name, contact_channel, alerts_matched
            FROM brand_watchlists
            ORDER BY created_at DESC
            LIMIT 100
            """
        ).fetchall()
    return [dict(r) for r in rows]


def match_custom_watchlist(hostname: str) -> dict[str, Any] | None:
    """So khớp tên miền mới cấp SSL trên CT Logs với danh sách Watchlist trường học/shop (Cấp 67)."""
    h = (hostname or "").strip().lower()
    if not h:
        return None
    for item in list_watchlist_domains():
        dom = str(item["domain"]).lower()
        kw = str(item["keyword"]).lower()
        if h == dom or h.endswith("." + dom):
            continue  # Chính chủ — không báo
        if len(kw) >= 4 and kw in h:
            return item
    return None


# ==================== CẤP 73: RADAR SÓNG LỪA ĐẢO BÙNG PHÁT 24H (Z-SCORE) ====================


def compute_scam_surge_24h() -> dict[str, Any]:
    """Tính Z-score mật độ thương hiệu bị giả mạo trong 24 giờ gần nhất từ `ct_alerts` + `community_reports` + `scans`."""
    now = datetime.now(timezone.utc)
    cutoff_24h = (now - timedelta(hours=24)).isoformat()
    counts_24h: Counter[str] = Counter()
    counts_all: Counter[str] = Counter()

    with _connect() as conn:
        for row in conn.execute("SELECT matched_brand_name, detected_at FROM ct_alerts WHERE matched_brand_name IS NOT NULL AND matched_brand_name != ''").fetchall():
            b = str(row["matched_brand_name"])
            counts_all[b] += 1
            if str(row["detected_at"]) >= cutoff_24h:
                counts_24h[b] += 1

        for row in conn.execute("SELECT targeted_brand, created_at FROM community_reports WHERE verification_status = 'verified_malicious' AND targeted_brand IS NOT NULL AND targeted_brand != ''").fetchall():
            b = str(row["targeted_brand"])
            counts_all[b] += 1
            if str(row["created_at"]) >= cutoff_24h:
                counts_24h[b] += 1

    all_brands = list(counts_24h.keys() | counts_all.keys())
    if not all_brands:
        return {
            "window_hours": 24,
            "generated_at": now.isoformat(),
            "surge_alerts": [],
            "status_vi": "Chưa có đợt bùng phát bất thường trong 24 giờ qua (hệ thống đang giám sát liên tục).",
        }

    vals = [float(counts_24h.get(b, 0)) for b in all_brands]
    mean_v = sum(vals) / len(vals)
    var_v = sum((x - mean_v) ** 2 for x in vals) / max(1, len(vals))
    std_v = math.sqrt(var_v)

    items = []
    for b in all_brands:
        c24 = int(counts_24h.get(b, 0))
        ctot = int(counts_all.get(b, 0))
        z = round((c24 - mean_v) / std_v, 2) if std_v > 1e-6 else (1.5 if c24 >= 2 else 0.0)
        level = "surge_high" if (z >= 1.5 and c24 >= 2) or c24 >= 5 else "elevated" if c24 >= 1 else "normal"
        items.append(
            {
                "brand_name": b,
                "count_24h": c24,
                "count_total": ctot,
                "z_score": z,
                "surge_level": level,
                "surge_label_vi": (
                    "🔥 SÓNG LỪA ĐẢO BÙNG PHÁT!"
                    if level == "surge_high"
                    else "⚠️ Đang có hoạt động giả mạo"
                    if level == "elevated"
                    else "Ổn định"
                ),
            }
        )
    items.sort(key=lambda x: (x["count_24h"], x["z_score"]), reverse=True)
    top_surge = [x for x in items if x["surge_level"] == "surge_high"]
    return {
        "window_hours": 24,
        "generated_at": now.isoformat(),
        "total_events_24h": sum(counts_24h.values()),
        "surge_count": len(top_surge),
        "surge_alerts": items[:12],
        "status_vi": (
            f"Phát hiện {len(top_surge)} thương hiệu đang bị tấn công giả mạo tăng đột biến (Z-score ≥ 1.5) trong 24h qua!"
            if top_surge
            else f"Đang theo dõi {len(items)} thương hiệu ({sum(counts_24h.values())} sự kiện trong 24h gần nhất)."
        ),
    }


# ==================== CẤP 75: CỔNG KHIẾU NẠI BÁO NHẦM CHO CHỦ WEBSITE ====================


def submit_fp_dispute(
    *,
    url: str,
    owner_org: str,
    contact_email: str,
    reason_vi: str,
) -> dict[str, Any]:
    """Chủ website gửi yêu cầu tái kiểm báo nhầm — hệ thống tự động chạy tái kiểm ngay lập tức (< 24h KPI)."""
    parsed = normalize_url(url)
    quick = run_quick_check(parsed.normalized_url)
    dispute_id = uuid.uuid4().hex[:12]
    now_iso = datetime.now(timezone.utc).isoformat()
    defanged = defang_url(parsed.normalized_url)

    # Tự động phân loại trạng thái tái kiểm ngay
    if quick["verdict"] == "safe":
        status = "auto_resolved_clean"
        resolution_vi = (
            f"Hệ thống tái kiểm tự động xác nhận '{parsed.registered_domain}' hiện đang ở mức AN TOÀN ({quick['risk_score']}/100)!"
        )
    elif quick["risk_score"] >= 85:
        status = "queued_manual_review_high_risk"
        resolution_vi = (
            f"Tái kiểm tự động vẫn ghi nhận tín hiệu rủi ro cao ({quick['risk_score']}/100: {quick.get('reason_vi', '')}). "
            "Yêu cầu đã được đưa vào hàng đợi soát xét thủ công trong < 24 giờ."
        )
    else:
        status = "queued_manual_review"
        resolution_vi = (
            f"Đã ghi nhận khiếu nại báo nhầm cho '{parsed.registered_domain}' (tái kiểm tự động: {quick['risk_score']}/100). "
            "Ban kỹ thuật sẽ phản hồi và cập nhật danh sách trắng trong < 24 giờ."
        )

    sql = """
        INSERT OR REPLACE INTO fp_disputes (
            dispute_id, created_at, defanged_url, registered_domain,
            owner_org, contact_email, reason_vi, auto_recheck_score,
            status, resolution_vi
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """
    params = (
        dispute_id,
        now_iso,
        defanged,
        parsed.registered_domain,
        (owner_org or "Chủ quản Website").strip()[:100],
        (contact_email or "").strip()[:120],
        (reason_vi or "").strip()[:500],
        int(quick["risk_score"]),
        status,
        resolution_vi,
    )
    with _connect() as conn:
        conn.execute(sql, params)
    replicate_write(sql, params)

    return {
        "dispute_id": dispute_id,
        "created_at": now_iso,
        "defanged_url": defanged,
        "registered_domain": parsed.registered_domain,
        "auto_recheck_score": int(quick["risk_score"]),
        "status": status,
        "sla_hours": 24,
        "resolution_vi": resolution_vi,
    }


def list_fp_disputes(limit: int = 20) -> list[dict[str, Any]]:
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT dispute_id, created_at, defanged_url, registered_domain,
                   owner_org, auto_recheck_score, status, resolution_vi
            FROM fp_disputes
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (max(1, min(100, int(limit))),),
        ).fetchall()
    return [dict(r) for r in rows]


# ==================== CẤP 78: BẢNG MINH BẠCH TÁC ĐỘNG ====================


def get_impact_transparency_stats() -> dict[str, Any]:
    """Cấp 78: Bảng Minh bạch Tác động tự cập nhật (số link đã quét/chặn, chiêu phổ biến, độ chính xác H1)."""
    with _connect() as conn:
        s_row = conn.execute(
            """
            SELECT COUNT(*) AS total,
                   SUM(CASE WHEN verdict = 'dangerous' THEN 1 ELSE 0 END) AS danger_cnt,
                   SUM(CASE WHEN verdict = 'suspicious' THEN 1 ELSE 0 END) AS susp_cnt,
                   SUM(CASE WHEN verdict = 'safe' THEN 1 ELSE 0 END) AS safe_cnt
            FROM scans
            """
        ).fetchone()
        ct_row = conn.execute("SELECT COUNT(*) AS cnt FROM ct_alerts").fetchone()
        cm_row = conn.execute(
            """
            SELECT COUNT(*) AS total,
                   SUM(CASE WHEN verification_status = 'verified_malicious' THEN 1 ELSE 0 END) AS verified,
                   SUM(CASE WHEN verification_status = 'rejected_clean' THEN 1 ELSE 0 END) AS rejected
            FROM community_reports
            """
        ).fetchone()
        cat_rows = conn.execute(
            """
            SELECT category, COUNT(*) AS cnt
            FROM community_reports
            WHERE verification_status = 'verified_malicious'
            GROUP BY category
            ORDER BY cnt DESC
            LIMIT 5
            """
        ).fetchall()

    fb = get_feedback_stats()
    return {
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "total_scans": int(s_row["total"] or 0) if s_row else 0,
        "dangerous_blocked": int(s_row["danger_cnt"] or 0) if s_row else 0,
        "suspicious_warned": int(s_row["susp_cnt"] or 0) if s_row else 0,
        "safe_verified": int(s_row["safe_cnt"] or 0) if s_row else 0,
        "ct_early_alerts_total": int(ct_row["cnt"] or 0) if ct_row else 0,
        "community_verified_scams": int(cm_row["verified"] or 0) if cm_row else 0,
        "community_false_reports_blocked": int(cm_row["rejected"] or 0) if cm_row else 0,
        "brands_protected": len(load_brands_registry()),
        "feedback_h1_accuracy_pct": fb["real_world_accuracy_pct"],
        "feedback_total": fb["total_feedback"],
        "top_monthly_tactics": [
            {"category": r["category"], "count": int(r["cnt"])} for r in cat_rows
        ]
        or [
            {"category": "Giả mạo Ngân hàng / Sinh trắc học / OTP", "count": 0},
            {"category": "Giả VNeID / Cơ quan Nhà nước (.apk)", "count": 0},
            {"category": "Việc nhẹ lương cao / Telegram nhiệm vụ", "count": 0},
        ],
    }


# ==================== CẤP 79: CẨM NANG NHANH THEO ĐỐI TƯỢNG (5 NGUYÊN TẮC / NHÓM) ====================


def get_audience_playbooks() -> dict[str, Any]:
    """Cấp 79: Cẩm nang nhanh 5 nguyên tắc vàng cho 3 nhóm đối tượng (Học sinh, Phụ huynh, Người bán hàng)."""
    return {
        "playbooks": [
            {
                "id": "students",
                "title_vi": "🎓 Học sinh / Sinh viên (5 Nguyên tắc Vàng)",
                "rules": [
                    "1. KHÔNG tin 'Việc nhẹ lương cao / Like video nhận 500k–1 triệu/ngày' và tuyệt đối không đóng cọc hay nạp tiền làm nhiệm vụ trên Telegram.",
                    "2. KHÔNG đăng nhập Facebook/Gmail/Game trên link tặng skin, bình chọn ảnh, hay học bổng lạ — luôn soi tên miền gốc bằng Lá Chắn Số trước khi chạm.",
                    "3. KHÔNG bấm Win+R → Ctrl+V khi gặp hộp thoại CAPTCHA giả (ClickFix) — CAPTCHA thật không bao giờ yêu cầu chạy lệnh máy tính.",
                    "4. KHÔNG gửi ảnh CCCD 2 mặt hoặc mã OTP cho người lạ tuyển dụng online hay app vay tiền nhanh.",
                    "5. Bật xác thực 2 lớp (2FA) cho Facebook, Gmail, Zalo và chia sẻ Lá Chắn Số giúp ông bà, cha mẹ cài đặt trên điện thoại.",
                ],
            },
            {
                "id": "parents_seniors",
                "title_vi": "👨‍👩‍👧 Phụ huynh & Người cao tuổi (5 Nguyên tắc Vàng)",
                "rules": [
                    "1. Công an, Viện kiểm sát, Tòa án, Thuế, Điện lực KHÔNG làm việc, không gửi lệnh bắt và không yêu cầu chuyển tiền xác minh qua Zalo/điện thoại.",
                    "2. TUYỆT ĐỐI KHÔNG cài tệp .apk gửi qua Zalo (giả VNeID, Dịch vụ công, Thuế) — kẻ gian sẽ chiếm quyền Trợ năng đọc trộm mã OTP!",
                    "3. Gặp cuộc gọi Video/nhắn tin người thân vay tiền gấp hoặc báo con cấp cứu → CÚP MÁY ngay và gọi điện thoại thường kiểm chứng bằng Mật khẩu Gia đình.",
                    "4. Chỉ cập nhật sinh trắc học ngân hàng trong ứng dụng chính thức hoặc tại quầy; không đọc mã OTP hay 3 số CVV cho bất kỳ ai.",
                    "5. Bật Chế độ Người cao tuổi trên Lá Chắn Số (nút 'Dán & Kiểm tra' 1 chạm) và ghép cặp cảnh báo đỏ với con cháu.",
                ],
            },
            {
                "id": "online_sellers",
                "title_vi": "🛍️ Chủ Shop & Người bán hàng Online (5 Nguyên tắc Vàng)",
                "rules": [
                    "1. KHÔNG giao hàng chỉ vì thấy ảnh chụp bill chuyển khoản — chỉ xác nhận khi thấy tiền thực sự cộng vào BIẾN ĐỘNG SỐ DƯ trên app ngân hàng!",
                    "2. Kiểm tra bảng mã VietQR tại quầy hằng ngày để tránh bị kẻ xấu dán đè mã QR giả tráo số tài khoản.",
                    "3. Cảnh giác tin nhắn giả Meta/Facebook báo 'Vi phạm bản quyền khóa Fanpage trong 24h' chứa link đánh cắp quyền quản trị viên.",
                    "4. Thêm tên miền shop vào Watchlist Cấp 67 của Lá Chắn Số để nhận cảnh báo sớm nếu kẻ gian lập tên miền nhái bán hàng giả.",
                    "5. Tuyệt đối không mở tệp đính kèm hóa đơn/đơn hàng đuôi lạ (.zip chứa .exe/.scr, .docm bật Macro) gửi từ khách hàng không rõ danh tính.",
                ],
            },
        ]
    }
