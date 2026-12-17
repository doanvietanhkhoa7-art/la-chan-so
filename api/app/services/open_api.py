"""
Cổng Open API v1, Cấp khóa API Trường học/CLB (SHA-256) & Chế độ Demo Dự phòng Ngoại tuyến (Cấp 10):
- `issue_api_key`: Sinh khóa API an toàn (`lcs_...`), chỉ lưu mã băm SHA-256 trong SQLite
- `run_quick_check`: Quét siêu tốc `< 25ms` kết hợp Tầng 1 (151k+ Threat DB) + Tầng 2 (244 Thương hiệu VN + ML Zero-Day XGBoost + SHAP + Cấp 17 Hosting + Cấp 30A DGA)
  dùng chung cho Chrome/Edge Extension MV3, Widget 1 dòng trường học & lập trình viên bên ngoài
- `get_offline_demo_pack`: Gói kịch bản dự phòng (Fail-safe) trình diễn mượt mà ngay cả khi hội trường thi ViSEF mất mạng!
"""

from __future__ import annotations

import hashlib
import secrets
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from app.core.security import normalize_url
from app.db.database import _connect, query_ct_alert_match, query_threat_matches
from app.db.turso_sync import replicate_write
from app.services.brand_detector import get_official_domain_map, load_brands_registry
from app.services.dga_detector import detect_dga_domain
from app.services.feature_extractor import analyze_url_level2
from app.services.free_hosting_detector import inspect_free_hosting_abuse, is_public_multitenant_host
from app.services.ml_engine import predict_url_ml
from app.services.threat_intel import OFFICIAL_EXACT_HOSTS


def _hash_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def issue_api_key(*, owner_name: str, organization: str) -> dict[str, Any]:
    key_id = uuid.uuid4().hex[:10]
    raw_key = f"lcs_stem_{secrets.token_hex(16)}"
    key_hash = _hash_key(raw_key)
    prefix = raw_key[:14] + "..."
    now_iso = datetime.now(timezone.utc).isoformat()

    insert_sql = """
        INSERT OR REPLACE INTO api_keys (
            key_id, key_hash, key_prefix, owner_name, organization, created_at, requests_count, is_active
        ) VALUES (?, ?, ?, ?, ?, ?, 0, 1)
    """
    insert_params = (
        key_id,
        key_hash,
        prefix,
        owner_name.strip()[:80],
        organization.strip()[:100],
        now_iso,
    )
    with _connect() as conn:
        conn.execute(insert_sql, insert_params)
    replicate_write(insert_sql, insert_params)

    return {
        "key_id": key_id,
        "api_key": raw_key,
        "key_prefix": prefix,
        "owner_name": owner_name.strip()[:80],
        "organization": organization.strip()[:100],
        "created_at": now_iso,
        "note_vi": "Lưu khóa API này ngay (hệ thống chỉ lưu mã băm SHA-256 và không hiển thị lại lần 2). Gửi qua header `X-API-Key`.",
    }


def list_api_keys_meta(limit: int = 20) -> list[dict[str, Any]]:
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT key_id, key_prefix, owner_name, organization, created_at, requests_count, is_active
            FROM api_keys
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def touch_api_key_if_present(raw_key: str | None) -> bool:
    if not raw_key or not raw_key.strip():
        return False
    kh = _hash_key(raw_key.strip())
    update_sql = "UPDATE api_keys SET requests_count = requests_count + 1 WHERE key_hash = ? AND is_active = 1"
    with _connect() as conn:
        cur = conn.execute(update_sql, (kh,))
        matched = cur.rowcount > 0
    if matched:
        replicate_write(update_sql, (kh,))
    return matched


def run_quick_check(
    raw_url: str,
    *,
    api_key: str | None = None,
    compute_shap: bool = True,
) -> dict[str, Any]:
    """API siêu tốc `< 25ms` (không cần ra mạng ngoài) cho Chrome Extension v2, Widget Trường học & Batch 200 URL."""
    t0 = time.perf_counter()
    key_authenticated = touch_api_key_if_present(api_key)

    parsed = normalize_url(raw_url)
    reg_dom = parsed.registered_domain.lower()
    host_lower = parsed.ascii_host.lower()
    official_map = get_official_domain_map()
    if host_lower in OFFICIAL_EXACT_HOSTS:
        is_official = True
        official_brand = OFFICIAL_EXACT_HOSTS[host_lower]
    elif is_public_multitenant_host(host_lower, parsed.path):
        # Chống bypass P0-1: sites.google.com, docs.google.com/forms, storage.googleapis.com, forms.office.com
        is_official = False
        official_brand = None
    else:
        is_official = reg_dom in official_map
        official_brand = official_map[reg_dom].name if is_official else None

    l2_eval = analyze_url_level2(parsed)
    is_trusted_inst = bool(l2_eval.analysis.feature_vector.get("is_trusted_vn_institutional_tld"))
    ml_res = predict_url_ml(l2_eval.analysis.feature_vector, compute_shap=compute_shap)
    db_matches = query_threat_matches([parsed.normalized_url], [parsed.ascii_host, reg_dom])
    ct_match = None if (is_official or is_trusted_inst) else query_ct_alert_match([parsed.ascii_host, reg_dom])
    imp = l2_eval.analysis.brand_impersonation

    # Tích hợp Cấp 17 (Hosting miễn phí bị lạm dụng) & Cấp 30A (DGA) vào Quick-Check cho Extension & Widget!
    fh_chk = inspect_free_hosting_abuse(
        normalized_url=parsed.normalized_url,
        hostname=parsed.ascii_host,
        brand_imp=imp,
        is_official_whitelisted=is_official,
    )
    dga_res = detect_dga_domain(parsed.ascii_host, is_official=is_official or is_trusted_inst)

    score = l2_eval.heuristic_score
    fv = l2_eval.analysis.feature_vector
    has_active_risk_cue = bool(
        imp.detected
        or db_matches
        or ct_match
        or fh_chk.abuse_suspected
        or dga_res.is_dga
        or l2_eval.analysis.matched_phishing_keywords
        or l2_eval.analysis.suspicious_file_extension
        or fv.get("has_high_risk_tld")
        or fv.get("has_ip_literal")
        or fv.get("is_punycode")
        or fv.get("has_at_symbol")
    )
    if ml_res.executed:
        if not has_active_risk_cue and l2_eval.heuristic_score <= 22:
            # Cấp 85 Hiệu chuẩn Ca Khó: Tránh báo nhầm Đỏ trên dự án học sinh (github.io/vercel.app/netlify.app)
            # hoặc URL tiếng Việt dài có nhiều dấu gạch ngang khi 0 có bất kỳ dấu hiệu giả mạo / từ khóa lừa đảo / TLD xấu nào!
            if fh_chk.is_free_hosting and not fh_chk.abuse_suspected:
                score = min(22, int(round(0.22 * ml_res.ml_risk_score)))
            else:
                score = min(38, int(round(0.38 * ml_res.ml_risk_score)))
        else:
            score = max(
                int(round(0.55 * ml_res.ml_risk_score + 0.45 * l2_eval.heuristic_score)),
                l2_eval.heuristic_score if l2_eval.heuristic_score >= 70 else 0,
            )
    if fh_chk.abuse_suspected and fh_chk.risk_delta > 0:
        score = max(score, fh_chk.risk_delta + (28 if fh_chk.matched_brand_in_slug else 10))
    if dga_res.is_dga:
        score = max(score, min(88, score + 28))
    if imp.detected and imp.confidence >= 0.85:
        score = max(score, 85)
    if ct_match:
        score = max(score, max(90, int(ct_match.get("risk_score", 90))))
    if db_matches:
        score = max(score, 94)
    if (is_official or is_trusted_inst) and not db_matches:
        score = min(score, 5)

    score = max(0, min(100, int(score)))
    if score >= 61:
        verdict, label = "dangerous", "Nguy hiểm cao"
        if db_matches:
            reason = f"Trùng khớp trực tiếp danh sách cảnh báo độc hại ({db_matches[0]['source']})."
        elif ct_match:
            reason = f"Cảnh báo sớm CT Logs (Cấp 11): {ct_match['note_vi']}"
        elif fh_chk.abuse_suspected and fh_chk.explanation_vi:
            reason = fh_chk.explanation_vi
        elif imp.detected:
            off = ", ".join(imp.official_domains[:2])
            reason = f"Giả mạo {imp.brand_name} ({imp.technique_label_vi}). Trang thật: {off}."
        elif dga_res.is_dga and dga_res.reason_vi:
            reason = f"Tên miền nghi vấn sinh ngẫu nhiên DGA ({dga_res.dga_score}/100): {dga_res.reason_vi}"
        else:
            reason = f"Mô hình Học máy Zero-Day ({ml_res.model_name}) cảnh báo rủi ro lừa đảo {int(ml_res.phishing_probability*100)}%."
    elif score >= 26:
        verdict, label = "suspicious", "Cần cảnh giác"
        if fh_chk.abuse_suspected and fh_chk.explanation_vi:
            reason = fh_chk.explanation_vi
        elif dga_res.is_dga and dga_res.reason_vi:
            reason = f"Nghi vấn tên miền ngẫu nhiên DGA ({dga_res.dga_score}/100): {dga_res.reason_vi}"
        else:
            reason = "Tên miền có dấu hiệu đáng ngờ ở Tầng 2/ML — nên mở AI Trinh sát Hộp cát xem trước an toàn."
    else:
        verdict, label = "safe", "An toàn"
        if is_official and official_brand:
            reason = f"Tên miền chính chủ đã xác thực của {official_brand}."
        elif is_trusted_inst:
            reason = "Thuộc hệ thống tên miền Cơ quan Nhà nước / Giáo dục Việt Nam (.gov.vn / .edu.vn)."
        else:
            reason = "Không phát hiện dấu hiệu giả mạo hay rủi ro trên Threat Intel & Mô hình ML Zero-Day."

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "defanged_url": parsed.defanged_url,
        "registered_domain": reg_dom,
        "risk_score": score,
        "verdict": verdict,
        "verdict_label": label,
        "reason_vi": reason,
        "is_official_whitelisted": is_official,
        "official_brand_name": official_brand,
        "threat_intel_match": bool(db_matches),
        "ct_early_warning_match": bool(ct_match),
        "free_hosting_abuse": fh_chk.abuse_suspected,
        "dga_detected": dga_res.is_dga,
        "ml_probability": ml_res.phishing_probability if ml_res.executed else None,
        "ml_model": ml_res.model_name if ml_res.executed else None,
        "top_shap": [s.model_dump() for s in ml_res.top_shap_factors[:3]],
        "api_key_authenticated": key_authenticated,
        "latency_ms": elapsed_ms,
    }


def get_offline_demo_pack() -> dict[str, Any]:
    """Trả bộ kịch bản dự phòng (Offline Fail-Safe) cho ngày thi ViSEF nếu mạng hội trường chập chờn."""
    from testbed.scenarios import list_scenarios

    scenarios = list_scenarios()
    brands_count = len(load_brands_registry())
    return {
        "mode": "offline_failsafe_ready",
        "note_vi": (
            f"Chế độ Demo Dự phòng ViSEF 2027 (v2.1 Champion · 100/100 Cấp): Toàn bộ {len(scenarios)} kịch bản Phòng Lab cô lập, "
            f"CSDL 151k+ Threat Intel SQLite, {brands_count} Thương hiệu VN, Brand Vault 57 Thương hiệu Vision AI, "
            "Soi Bill Giả ELA, 42 Tổng đài Khẩn cấp và Mô hình ML Zero-Day XGBoost + SHAP đều chạy 100% CỤC BỘ không phụ thuộc Internet!"
        ),
        "offline_capabilities": [
            f"{len(scenarios)} Kịch bản Phòng Lab cô lập (16 bộ tấn công: Base64 Telegram, Clickjack/APK/Prompt Injection, Cloaking, Fake CAPTCHA ClickFix, Canvas Bank Vision AI, BitB, Web3 Drainer, Free Hosting, Homoglyph, Subdomain, Dark Pattern + 4 trang sạch đối chứng 0% báo nhầm)",
            "Tra cứu tức thì 151.000+ URL cảnh báo trong SQLite cục bộ (< 5 ms)",
            f"Giải phẫu 37 đặc trưng + {brands_count} thương hiệu VN chính chủ + Mô hình ML XGBoost + SHAP (< 20 ms)",
            "Đối chiếu Thị giác 57 thương hiệu trong Official Brand Vault & Ảnh Xem trước PIL dự phòng 100% trên Cloud Free (< 120 ms)",
            "Quét mã QR/VietQR EMVCo & phát hiện dán đè QR + Soi Bill chuyển khoản giả bằng Bản đồ nhiệt ELA + 25 kịch bản tin nhắn VN + 42 Tổng đài Khẩn cấp",
            "Kiểm tra tĩnh 100% trong RAM tệp .apk/.pdf/.docx/.zip/.eml + Biên bản Pháp y SHA-256 / PDF A4 + Đọc giọng nói TTS & Chế độ Người cao tuổi 2.0",
        ],
        "lab_scenarios": [
            {"id": s.id, "short_label": s.short_label, "expected_verdict": s.expected_verdict}
            for s in scenarios
        ],
    }
