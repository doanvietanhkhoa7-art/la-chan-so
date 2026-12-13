"""
Cấp 32 (⭐ LÕI THI) & Cấp 33 (🛡️) — Giải thích Trực quan Lên Ảnh Website & Đối chiếu Trang Chính chủ:
- Cấp 32 (`build_preview_annotations`):
  * Sinh danh sách khung khoanh đỏ/vàng (`PreviewAnnotation`) theo tọa độ phần trăm `(x_pct, y_pct, w_pct, h_pct)`
    ưu tiên lấy trực tiếp từ `getBoundingClientRect()` của Hộp cát Playwright (`source="dom_bbox"`) và tự fallback
    bố cục chuẩn (`source="heuristic_layout"`) khi chạy xem trước ảnh siêu nhẹ trên Cloud Free 512MB RAM!
  * Giúp người dùng nhìn phát hiểu ngay: "Logo/tiêu đề giả ở đây", "Ô đòi Mật khẩu/OTP ở đây", "Khung iframe ẩn ở đây"...
- Cấp 33 (`build_official_comparison`):
  * Khi phát hiện giả mạo thương hiệu (Tầng 2 URL, Tầng 4 Vision AI hoặc Ký sinh Hosting miễn phí), đặt cạnh nhau
    trang đang nghi vấn vs Trang chính chủ từ Kho 240+ Thương hiệu VN (Cấp 31): Tên miền, SSL, Tuổi đời & Link xác thực!
"""

from __future__ import annotations

from typing import Any

from app.models.schemas import (
    BrandImpersonationInfo,
    FreeHostingInfo,
    OfficialComparisonInfo,
    PreviewAnnotation,
    RdapInfo,
    SandboxAuditResult,
    SslInfo,
    VisionAuditResult,
    WaybackHistoryInfo,
)
from app.services.brand_detector import get_brand_by_id, load_brands_registry


def _clamp_box(x: float, y: float, w: float, h: float) -> tuple[float, float, float, float]:
    x = max(1.0, min(92.0, round(x, 1)))
    y = max(1.0, min(90.0, round(y, 1)))
    w = max(8.0, min(100.0 - x - 1.0, round(w, 1)))
    h = max(7.0, min(100.0 - y - 1.0, round(h, 1)))
    return x, y, w, h


def build_preview_annotations(
    *,
    verdict: str,
    brand_imp: BrandImpersonationInfo | None,
    sandbox_audit: SandboxAuditResult | None,
    vision_audit: VisionAuditResult | None,
    dom_bboxes: dict[str, dict[str, float]] | None = None,
) -> list[PreviewAnnotation]:
    """
    Cấp 32 — Tạo danh sách khung khoanh đỏ/vàng giải thích trực tiếp lên ảnh chụp Website.
    Không gắn khung đỏ trên trang đã xác định An toàn (trừ trường hợp có tín hiệu mã độc chủ động).
    """
    if verdict == "safe" and not (
        sandbox_audit
        and (
            sandbox_audit.exfiltration_endpoints
            or sandbox_audit.fake_captcha_clickfix_detected
            or sandbox_audit.bitb_detected
            or sandbox_audit.web3_drainer_detected
        )
    ):
        return []

    bboxes = dom_bboxes or {}
    annotations: list[PreviewAnnotation] = []

    def _add(
        ann_id: str,
        severity: str,
        label_vi: str,
        detail_vi: str,
        bbox_key: str,
        fallback_box: tuple[float, float, float, float],
    ) -> None:
        raw = bboxes.get(bbox_key)
        if raw and raw.get("w_pct", 0) >= 4 and raw.get("h_pct", 0) >= 3:
            x, y, w, h = _clamp_box(raw["x_pct"], raw["y_pct"], raw["w_pct"], raw["h_pct"])
            src = "dom_bbox"
        else:
            x, y, w, h = _clamp_box(*fallback_box)
            src = "heuristic_layout"
        annotations.append(
            PreviewAnnotation(
                id=ann_id,
                severity=severity,  # type: ignore[arg-type]
                label_vi=label_vi,
                detail_vi=detail_vi,
                x_pct=x,
                y_pct=y,
                w_pct=w,
                h_pct=h,
                source=src,  # type: ignore[arg-type]
            )
        )

    # 1. Cửa sổ đăng nhập giả BitB (Cấp 24)
    if sandbox_audit and sandbox_audit.bitb_detected:
        _add(
            "bitb_chrome",
            "danger",
            "🪟 Cửa sổ & thanh địa chỉ giả (BitB) ở đây",
            "Thanh địa chỉ HTTPS vẽ giả ngay bên trong trang web để lừa nhập mật khẩu.",
            "bitb_window",
            (20.0, 10.0, 60.0, 22.0),
        )

    # 2. Giả mạo Logo / Thương hiệu (Tầng 2 hoặc Vision AI / Canvas)
    if vision_audit and vision_audit.visual_impersonation_detected:
        bname = vision_audit.matched_brand_name or "thương hiệu uy tín"
        lbl = (
            f"🎨 Giao diện {bname} vẽ bằng <canvas> giả ở đây"
            if vision_audit.is_canvas_or_image_phish
            else f"🚩 Logo / giao diện giả {bname} ở đây"
        )
        _add(
            "visual_brand_spoof",
            "danger",
            lbl,
            vision_audit.visual_summary_vi[:160],
            "canvas_hero" if vision_audit.is_canvas_or_image_phish else "header_brand",
            (14.0, 6.0, 72.0, 22.0),
        )
    elif brand_imp and brand_imp.detected and brand_imp.brand_name:
        _add(
            "brand_header_spoof",
            "danger",
            f"🚩 Nhái thương hiệu {brand_imp.brand_name} tại đây",
            brand_imp.explanation_vi or "Tên miền không khớp địa chỉ chính thức của tổ chức.",
            "header_brand",
            (12.0, 5.0, 76.0, 18.0),
        )

    # 3. Fake CAPTCHA ClickFix
    if sandbox_audit and sandbox_audit.fake_captcha_clickfix_detected:
        _add(
            "fake_captcha",
            "danger",
            "🤖 Hộp thoại CAPTCHA giả (ClickFix) ở đây",
            "Giả mạo xác minh robot để lén ghi lệnh PowerShell/MSHTA vào Clipboard!",
            "captcha_lure",
            (22.0, 28.0, 56.0, 42.0),
        )

    # 4. Ô đòi Mật khẩu / OTP / Thẻ / CCCD (Cấp 27)
    if sandbox_audit and (sandbox_audit.sensitive_forms_count > 0 or sandbox_audit.form_audit_summary_vi):
        is_danger_form = bool(
            sandbox_audit.exfiltration_endpoints
            or any(f.risk_level == "danger" for f in (sandbox_audit.sensitive_forms_audit or []))
        )
        _add(
            "sensitive_form_box",
            "danger" if is_danger_form else "warning",
            "🔐 Ô đòi Mật khẩu / OTP ở đây!" if is_danger_form else "🔐 Biểu mẫu nhạy cảm ở đây",
            sandbox_audit.form_audit_summary_vi
            or "Trang yêu cầu nhập Mật khẩu/OTP — kiểm tra kỹ tên miền trước khi điền.",
            "sensitive_form",
            (22.0, 32.0, 56.0, 44.0),
        )

    # 5. Clickjacking iframe ẩn
    if sandbox_audit and sandbox_audit.hidden_iframes_count > 0:
        _add(
            "clickjack_iframe",
            "danger",
            "⚠️ Khung iframe trong suốt (Clickjacking) phủ đè!",
            "Lớp khung ẩn opacity:0 bẫy người dùng bấm nhầm vào thao tác ngoài ý muốn.",
            "hidden_iframe",
            (18.0, 55.0, 64.0, 30.0),
        )

    # 6. Nút dụ tải tệp .apk / .exe
    has_apk_ev = bool(
        sandbox_audit
        and (
            sandbox_audit.blocked_downloads_count > 0
            or any(e.category == "drive_by_download" for e in (sandbox_audit.code_evidences or []))
        )
    )
    if has_apk_ev:
        _add(
            "malicious_download",
            "danger",
            "📥 Liên kết dụ tải tệp .apk / .exe nguy hiểm ở đây!",
            "Kịch bản giả VNeID/Thuế/Ngân hàng ép tải tệp cài đặt mã độc.",
            "download_button",
            (25.0, 72.0, 50.0, 18.0),
        )

    return annotations[:5]


def _resolve_brand_entry(brand_id: str | None, brand_name: str | None):
    if brand_id:
        entry = get_brand_by_id(brand_id)
        if entry:
            return entry
    if brand_name:
        low = brand_name.lower()
        for b in load_brands_registry():
            if b.name.lower() == low or b.id in low or low in b.name.lower():
                return b
    return None


def build_official_comparison(
    *,
    suspect_domain: str,
    is_official_whitelisted: bool,
    brand_imp: BrandImpersonationInfo | None,
    vision_audit: VisionAuditResult | None,
    free_hosting_info: FreeHostingInfo | None,
    ssl_info: SslInfo,
    rdap_info: RdapInfo,
    wayback_history: WaybackHistoryInfo | None,
) -> OfficialComparisonInfo | None:
    """
    Cấp 33 — Đặt cạnh nhau Web nghi vấn vs Trang chính chủ (Tên miền, SSL, Tuổi đời & Link xác thực)
    mỗi khi phát hiện dấu hiệu giả mạo thương hiệu!
    """
    if is_official_whitelisted:
        return None

    brand_id: str | None = None
    brand_name: str | None = None
    official_domains: list[str] = []
    reason_vi = ""

    if vision_audit and vision_audit.visual_impersonation_detected:
        brand_id = vision_audit.matched_brand_id
        brand_name = vision_audit.matched_brand_name
        official_domains = list(vision_audit.matched_official_domains or [])
        reason_vi = (
            f"Giao diện trang web mô phỏng {brand_name} (tương đồng thị giác "
            f"{int(vision_audit.visual_similarity * 100)}%) nhưng chạy trên tên miền lạ '{suspect_domain}'."
        )
    elif brand_imp and brand_imp.detected:
        brand_id = brand_imp.brand_id
        brand_name = brand_imp.brand_name
        official_domains = list(brand_imp.official_domains or [])
        reason_vi = brand_imp.explanation_vi or (
            f"Tên miền '{suspect_domain}' sử dụng kỹ thuật {brand_imp.technique_label_vi} để giả mạo {brand_name}."
        )
    elif free_hosting_info and free_hosting_info.abuse_suspected and free_hosting_info.matched_brand_in_slug:
        brand_name = free_hosting_info.matched_brand_in_slug
        reason_vi = free_hosting_info.explanation_vi or (
            f"Trang ký sinh nền tảng miễn phí {free_hosting_info.platform_name} nhưng gắn tên thương hiệu {brand_name}."
        )
    else:
        return None

    entry = _resolve_brand_entry(brand_id, brand_name)
    if entry:
        brand_id = entry.id
        brand_name = entry.name
        if not official_domains:
            official_domains = list(entry.official_domains)
        verified_url = entry.verified_url or (f"https://{official_domains[0]}" if official_domains else "")
        verified_date = entry.verified_date or "2026-12-13"
        category = entry.category
    else:
        verified_url = f"https://{official_domains[0]}" if official_domains else ""
        verified_date = "2026-12-13"
        category = (brand_imp.brand_category if brand_imp else "") or "organization"

    official_dom = official_domains[0] if official_domains else ""
    if not official_dom or official_dom == suspect_domain:
        return None

    # Tóm tắt SSL của trang nghi vấn
    if not ssl_info.uses_https:
        suspect_ssl = "Không có HTTPS (HTTP trần — không mã hóa)"
    elif ssl_info.is_valid is False:
        suspect_ssl = "Chứng chỉ SSL KHÔNG hợp lệ / tự ký"
    elif ssl_info.is_newly_issued_dv:
        suspect_ssl = f"SSL miễn phí DV mới cấp ({ssl_info.cert_age_days} ngày — {ssl_info.issuer or 'CA miễn phí'})"
    elif ssl_info.cert_type and ssl_info.cert_type != "unknown":
        suspect_ssl = f"Chứng chỉ {ssl_info.cert_type} ({ssl_info.issuer or 'không xác định tổ chức'})"
    else:
        suspect_ssl = f"Không xác thực tên tổ chức ({ssl_info.issuer or 'không rõ'})"

    # Tóm tắt tuổi đời của trang nghi vấn
    age_bits: list[str] = []
    if rdap_info.available and rdap_info.domain_age_days is not None:
        if rdap_info.domain_age_days < 30:
            age_bits.append(f"⚠️ Tên miền siêu mới ({rdap_info.domain_age_days} ngày tuổi)")
        else:
            age_bits.append(f"{rdap_info.domain_age_days} ngày tuổi")
    else:
        age_bits.append("Không có hồ sơ tuổi tên miền (hoặc tên miền phụ miễn phí)")

    if wayback_history and wayback_history.has_history and wayback_history.first_archived_year:
        age_bits.append(f"Wayback từ {wayback_history.first_archived_year}")
    else:
        age_bits.append("Chưa có lịch sử trên Internet Archive")

    return OfficialComparisonInfo(
        triggered=True,
        brand_id=brand_id,
        brand_name=brand_name or official_dom,
        brand_category=category,
        suspect_domain=suspect_domain,
        official_domain=official_dom,
        official_url=verified_url,
        verified_date=verified_date,
        suspect_ssl_summary=suspect_ssl,
        official_ssl_expected=f"SSL hợp lệ chính chủ cấp riêng cho tên miền {official_dom}",
        suspect_age_summary=" · ".join(age_bits),
        official_age_expected=f"Tổ chức chính thống đã xác thực trong Kho 240+ Thương hiệu VN (kiểm tra ngày {verified_date})",
        mismatch_summary_vi=reason_vi,
    )
