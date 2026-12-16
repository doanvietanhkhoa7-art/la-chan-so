"""
Dịch vụ Cộng đồng 'Hiệp sĩ Lá Chắn Số' & Bản đồ Radar Lừa đảo (Cấp 8):
- Cơ chế Chống Báo cáo Oan / Chống Phá hoại (Anti-Abuse AI Verification):
  * Mọi đường link do cộng đồng gửi KHÔNG BAO GIỜ bị đưa thẳng vào danh sách đen
  * Hệ thống tự động kiểm tra Bảo chứng 244 Thương hiệu Chính chủ VN + Trang uy tín toàn cầu + .gov.vn/.edu.vn
    => lập tức TỪ CHỐI các báo cáo oan nhắm vào `google.com`, `vnexpress.net`, `vietcombank.com.vn`...
  * Các link khác được kiểm chứng chéo qua Tầng 1 Threat DB + Tầng 2 (37 Đặc trưng + ML Zero-Day) trước khi công bố lên Radar!
"""

from __future__ import annotations

import uuid
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from app.core.security import normalize_url
from app.db.database import _connect, query_threat_matches
from app.db.turso_sync import replicate_write
from app.models.schemas import CommunityRadarResponse, CommunityReportResponse
from app.services.brand_detector import get_official_domain_map
from app.services.feature_extractor import analyze_url_level2
from app.services.ml_engine import predict_url_ml

TRUSTED_GLOBAL_DOMAINS = {
    "google.com", "google.com.vn", "youtube.com", "wikipedia.org", "github.com",
    "microsoft.com", "apple.com", "cloudflare.com", "vnexpress.net", "tuoitre.vn",
    "thanhnien.vn", "dantri.com.vn", "vietnamnet.vn", "baochinhphu.vn", "chinhphu.vn",
    "facebook.com", "zalo.me", "shopee.vn", "tiki.vn", "lazada.vn",
}


def submit_community_report(
    *,
    raw_url: str,
    category: str = "phishing",
    reporter_alias: str = "Hiệp sĩ Ẩn danh",
    note: str = "",
) -> CommunityReportResponse:
    parsed = normalize_url(raw_url)
    reg_dom = parsed.registered_domain.lower()
    official_map = get_official_domain_map()

    l2_eval = analyze_url_level2(parsed)
    is_trusted_inst = bool(l2_eval.analysis.feature_vector.get("is_trusted_vn_institutional_tld"))
    ml_res = predict_url_ml(l2_eval.analysis.feature_vector)
    db_matches = query_threat_matches([parsed.normalized_url], [parsed.ascii_host, reg_dom])

    # 1. Lá chắn Chống Báo cáo Oan (Anti-Abuse Guard)
    if (reg_dom in official_map or reg_dom in TRUSTED_GLOBAL_DOMAINS or is_trusted_inst) and not db_matches:
        brand_label = official_map[reg_dom].name if reg_dom in official_map else reg_dom
        status = "rejected_clean"
        ai_score = 0
        verify_note = (
            f"Từ chối tự động (Chống báo cáo oan): '{reg_dom}' là tên miền chính chủ / tổ chức uy tín "
            f"({brand_label}) đã được Lá Chắn Số bảo chứng."
        )
        targeted_brand = None
    else:
        # 2. Xác minh chéo bằng Tầng 1 + Tầng 2 + ML Zero-Day
        ai_score = l2_eval.heuristic_score
        if ml_res.executed:
            ai_score = max(ai_score, int(round(0.55 * ml_res.ml_risk_score + 0.45 * l2_eval.heuristic_score)))
        if l2_eval.analysis.brand_impersonation.detected and l2_eval.analysis.brand_impersonation.confidence >= 0.85:
            ai_score = max(ai_score, 85)
        if db_matches:
            ai_score = max(ai_score, 94)

        imp = l2_eval.analysis.brand_impersonation
        targeted_brand = imp.brand_name if imp.detected else None
        if ai_score >= 61:
            status = "verified_malicious"
            verify_note = (
                f"AI ĐÃ XÁC MINH NGUY HIỂM ({ai_score}/100): "
                + (
                    f"Phát hiện giả mạo {targeted_brand} ({imp.technique_label_vi})."
                    if targeted_brand
                    else (
                        "Khớp trực tiếp cơ sở dữ liệu cảnh báo mối đe dọa Tầng 1."
                        if db_matches
                        else f"Mô hình Học máy Zero-Day ({ml_res.model_name}) xác nhận rủi ro cao ({int(ml_res.phishing_probability*100)}%)."
                    )
                )
            )
        elif ai_score >= 26:
            status = "needs_review"
            verify_note = (
                f"Đã tiếp nhận vào hàng đợi kiểm duyệt sâu ({ai_score}/100): có dấu hiệu đáng ngờ cần xác minh thêm qua Hộp cát."
            )
        else:
            status = "rejected_clean"
            verify_note = (
                f"Chưa đủ bằng chứng độc hại ({ai_score}/100): đường link không có dấu hiệu lừa đảo trên Tầng 1–2 & ML nên KHÔNG bị đưa vào danh sách đen."
            )

    report_id = uuid.uuid4().hex[:10]
    created_at = datetime.now(timezone.utc).isoformat()
    safe_alias = (reporter_alias or "Hiệp sĩ Ẩn danh").strip()[:60] or "Hiệp sĩ Ẩn danh"
    safe_cat = (category or "phishing").strip()[:60] or "phishing"

    # Cấp 74: Kiểm tra điểm uy tín người báo cáo — giảm trọng số / chống đầu độc dữ liệu nếu liên tục báo cáo oan
    rep = get_reporter_reputation(safe_alias)
    if rep["poison_suspected"] and status == "needs_review":
        status = "rejected_clean"
        verify_note = (
            f"Đã hạ trọng số chống đầu độc dữ liệu (uy tín người gửi {rep['reputation_score']}/100): "
            "cần bằng chứng kỹ thuật mức nguy hiểm cao từ AI mới đưa vào Radar."
        )

    insert_sql = """
        INSERT OR REPLACE INTO community_reports (
            report_id, created_at, normalized_url, defanged_url, registered_domain,
            category, reporter_alias, note, verification_status, ai_risk_score,
            verification_note_vi, targeted_brand
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """
    insert_params = (
        report_id,
        created_at,
        parsed.normalized_url,
        parsed.defanged_url,
        reg_dom,
        safe_cat,
        safe_alias,
        (note or "").strip()[:500],
        status,
        ai_score,
        verify_note,
        targeted_brand,
    )
    with _connect() as conn:
        conn.execute(insert_sql, insert_params)
    replicate_write(insert_sql, insert_params)

    return CommunityReportResponse(
        report_id=report_id,
        created_at=created_at,
        defanged_url=parsed.defanged_url,
        registered_domain=reg_dom,
        category=safe_cat,
        reporter_alias=safe_alias,
        verification_status=status,  # type: ignore[arg-type]
        ai_risk_score=ai_score,
        verification_note_vi=verify_note,
        targeted_brand=targeted_brand,
    )


def get_scam_radar(limit: int = 12) -> CommunityRadarResponse:
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT report_id, created_at, defanged_url, registered_domain, category,
                   reporter_alias, verification_status, ai_risk_score,
                   verification_note_vi, targeted_brand
            FROM community_reports
            ORDER BY created_at DESC
            LIMIT 250
            """
        ).fetchall()

    total = len(rows)
    verified = [r for r in rows if r["verification_status"] == "verified_malicious"]
    rejected = [r for r in rows if r["verification_status"] == "rejected_clean"]

    brand_counts = Counter(r["targeted_brand"] for r in verified if r["targeted_brand"])
    cat_counts = Counter(r["category"] for r in verified)

    top_brands = [{"brand": b, "count": c} for b, c in brand_counts.most_common(6)]
    top_cats = [{"category": k, "count": v} for k, v in cat_counts.most_common(6)]

    # Nếu chưa có dữ liệu cộng đồng thật trên máy mới cài, hiển thị số liệu nền tham chiếu rõ nhãn
    recent_models = [
        CommunityReportResponse(
            report_id=r["report_id"],
            created_at=r["created_at"],
            defanged_url=r["defanged_url"],
            registered_domain=r["registered_domain"],
            category=r["category"],
            reporter_alias=r["reporter_alias"],
            verification_status=r["verification_status"],
            ai_risk_score=int(r["ai_risk_score"]),
            verification_note_vi=r["verification_note_vi"],
            targeted_brand=r["targeted_brand"],
        )
        for r in verified[:limit]
    ]

    return CommunityRadarResponse(
        total_reports=total,
        verified_malicious_count=len(verified),
        rejected_false_reports_count=len(rejected),
        top_targeted_brands=top_brands,
        top_categories=top_cats,
        recent_verified_reports=recent_models,
    )


def get_reporter_reputation(reporter_alias: str) -> dict[str, Any]:
    """Cấp 74: Tính điểm uy tín (0–100) cho từng tài khoản cộng đồng & phát hiện hành vi cố tình báo cáo oan (đầu độc)."""
    clean_alias = (reporter_alias or "").strip()[:60]
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT verification_status FROM community_reports
            WHERE LOWER(reporter_alias) = LOWER(?)
            """,
            (clean_alias,),
        ).fetchall()
    total = len(rows)
    verified = sum(1 for r in rows if r["verification_status"] == "verified_malicious")
    rejected = sum(1 for r in rows if r["verification_status"] == "rejected_clean")
    score = max(0, min(100, 60 + verified * 10 - rejected * 25))
    poison_suspected = rejected >= 2 and rejected > verified
    return {
        "reporter_alias": clean_alias,
        "total_reports": total,
        "verified_count": verified,
        "rejected_false_count": rejected,
        "reputation_score": score,
        "poison_suspected": poison_suspected,
        "tier_vi": (
            "⚠️ Nghi ngờ báo cáo oan / Giảm trọng số"
            if poison_suspected
            else "🏆 Hiệp sĩ Uy tín cao"
            if score >= 80
            else "🛡️ Cộng tác viên"
        ),
    }


def list_community_reputation_board(limit: int = 15) -> list[dict[str, Any]]:
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT reporter_alias,
                   COUNT(*) AS total,
                   SUM(CASE WHEN verification_status = 'verified_malicious' THEN 1 ELSE 0 END) AS verified,
                   SUM(CASE WHEN verification_status = 'rejected_clean' THEN 1 ELSE 0 END) AS rejected
            FROM community_reports
            GROUP BY LOWER(reporter_alias)
            ORDER BY verified DESC, total DESC
            LIMIT ?
            """,
            (max(1, min(50, int(limit))),),
        ).fetchall()
    out = []
    for r in rows:
        ver = int(r["verified"] or 0)
        rej = int(r["rejected"] or 0)
        score = max(0, min(100, 60 + ver * 10 - rej * 25))
        out.append(
            {
                "reporter_alias": r["reporter_alias"],
                "total_reports": int(r["total"] or 0),
                "verified_count": ver,
                "rejected_false_count": rej,
                "reputation_score": score,
                "poison_suspected": rej >= 2 and rej > ver,
            }
        )
    return out
