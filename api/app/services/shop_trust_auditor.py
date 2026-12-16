"""
Cấp 46 (🛡️) — Kiểm tra Độ Tin cậy Cửa hàng / Shop Online (`shop_trust_auditor.py`):
- Tự động kích hoạt khi trang web có dấu hiệu cửa hàng bán lẻ / sàn TMĐT (hoặc giả mạo sàn TMĐT VN):
  1. Đối chiếu tuổi tên miền (RDAP) & lịch sử tồn tại (Wayback Machine)
  2. Kiểm tra giả mạo sàn TMĐT uy tín (Shopee, Lazada, Tiki, Thế Giới Di Động, Điện Máy Xanh, FPT Shop...)
  3. Kiểm tra chiêu giảm giá ảo 80%–99% kết hợp đếm ngược tạo khan hiếm giả (Dark Pattern)
  4. Kiểm tra tính minh bạch cửa hàng trong HTML (chính sách đổi trả, địa chỉ liên hệ, hotline, mã số thuế/Bộ Công Thương)
  5. Cảnh báo cửa hàng lập trên nền tảng hosting miễn phí
- Trả về thẻ `ShopTrustResult` ("Độ tin cậy cửa hàng") hiển thị trực tiếp trên Tab 1!
"""

from __future__ import annotations

import re
from typing import Any

from app.models.schemas import (
    FreeHostingInfo,
    Level2AnalysisResult,
    RdapInfo,
    SandboxAuditResult,
    ShopTrustResult,
    WaybackHistoryInfo,
)

SHOP_INTENT_TOKENS = (
    "giỏ hàng", "mua ngay", "thêm vào giỏ", "thanh toán khi nhận hàng", "đặt hàng",
    "khuyến mãi", "giảm giá", "sản phẩm", "cửa hàng", "shop", "store", "flash sale",
    "checkout", "add to cart", "free ship", "miễn phí vận chuyển", "giá sốc",
)
EXTREME_DISCOUNT_RE = re.compile(r"(?:giảm|sale|off)\s*(?:tới|đến|sock|sốc)?\s*(?:8\d|9\d)\s*%", re.IGNORECASE)
TRANSPARENCY_POLICY_KWS = ("chính sách đổi trả", "chính sách bảo hành", "điều khoản", "return policy", "bảo mật thông tin")
TRANSPARENCY_CONTACT_KWS = ("mã số thuế", "mst", "địa chỉ:", "hotline", "tổng đài", "đã thông báo bộ công thương", "online.gov.vn")
ECOMMERCE_BRAND_CATS = {"ecommerce", "retail"}


def evaluate_shop_trust(
    *,
    final_url: str,
    registered_domain: str,
    level2: Level2AnalysisResult,
    rdap_info: RdapInfo,
    is_official_whitelisted: bool = False,
    official_brand_name: str | None = None,
    wayback: WaybackHistoryInfo | None = None,
    free_hosting: FreeHostingInfo | None = None,
    sandbox_audit: SandboxAuditResult | None = None,
    html_snippet: str = "",
) -> ShopTrustResult:
    """Đánh giá Độ tin cậy Cửa hàng Online (chỉ kích hoạt với trang mua sắm/TMĐT để giữ 0% nhiễu cho trang khác)."""
    url_l = (final_url or "").lower()
    html_l = (html_snippet or "").lower()
    title_l = (sandbox_audit.page_title or "").lower() if sandbox_audit else ""
    combined = f"{url_l} {title_l} {html_l[:25000]}"

    brand_imp = level2.brand_impersonation
    is_ecom_impersonation = bool(
        brand_imp.detected
        and (
            (brand_imp.brand_category or "").lower() in ECOMMERCE_BRAND_CATS
            or any(k in (brand_imp.brand_name or "").lower() for k in ("shopee", "lazada", "tiki", "sendo", "điện máy", "thế giới di động", "fpt shop", "cellphones", "hasaki", "guardian", "tiktok shop"))
        )
    )
    is_official_ecom = bool(
        is_official_whitelisted
        and any(k in (official_brand_name or "").lower() for k in ("shopee", "lazada", "tiki", "sendo", "điện máy", "thế giới di động", "fpt shop", "cellphones", "hasaki", "concung", "bachhoaxanh"))
    )

    shop_hits = sum(1 for tok in SHOP_INTENT_TOKENS if tok in combined)
    url_shop_cue = any(k in url_l for k in ("shop", "store", "sale", "muahang", "khuyenmai", "giay", "hanghieu", "outlet"))

    triggered = is_ecom_impersonation or is_official_ecom or shop_hits >= 2 or (url_shop_cue and shop_hits >= 1)
    if not triggered:
        return ShopTrustResult(triggered=False)

    # Nếu là sàn TMĐT / chuỗi bán lẻ chính chủ xác thực trong Kho 244 thương hiệu VN
    if is_official_ecom:
        return ShopTrustResult(
            triggered=True,
            trust_score=96,
            trust_level="high",
            trust_label_vi="Độ tin cậy Cao (Sàn TMĐT / Chuỗi bán lẻ Chính chủ)",
            summary_vi=f"Cửa hàng thuộc hệ thống chính chủ đã xác thực của {official_brand_name} ({registered_domain}).",
            positive_signals_vi=[
                f"Tên miền chính chủ đã xác thực trong Kho 244 Thương hiệu VN ({registered_domain}).",
                "Có chứng chỉ bảo mật và lịch sử vận hành rõ ràng.",
            ],
            warning_signals_vi=[],
        )

    trust_score = 78
    positives: list[str] = []
    warnings: list[str] = []

    # 1. Giả mạo sàn TMĐT uy tín
    if is_ecom_impersonation:
        trust_score -= 62
        warnings.append(
            f"Giả mạo sàn/chuỗi bán lẻ '{brand_imp.brand_name}' trên tên miền lạ '{registered_domain}' "
            f"(trang chính thức: {', '.join(brand_imp.official_domains[:2])})."
        )

    # 2. Tuổi tên miền & Wayback Machine
    age = rdap_info.domain_age_days
    if age is not None:
        if age < 30:
            trust_score -= 28
            warnings.append(f"Tên miền cửa hàng cực kỳ non trẻ (mới đăng ký {age} ngày) — rủi ro shop lập chớp nhoáng lừa cọc.")
        elif age < 90:
            trust_score -= 14
            warnings.append(f"Tên miền cửa hàng còn mới ({age} ngày).")
        elif age >= 365:
            trust_score += 8
            positives.append(f"Tên miền cửa hàng đã hoạt động ổn định {age:,} ngày (~{age / 365.25:.1f} năm).")

    if wayback and wayback.has_history and wayback.first_archived_year:
        positives.append(f"Có lịch sử lưu trữ công khai trên Internet Archive từ năm {wayback.first_archived_year}.")

    # 3. Cửa hàng dựng trên hosting miễn phí
    if free_hosting and free_hosting.is_free_hosting:
        trust_score -= 24
        warnings.append(f"Cửa hàng dựng trên nền tảng tạo web miễn phí ({free_hosting.platform_name}) — khó xác minh pháp nhân khi tranh chấp.")

    # 4. Giảm giá ảo 80–99% + Dark Pattern đếm ngược
    has_extreme_sale = bool(EXTREME_DISCOUNT_RE.search(combined))
    has_dark_pattern = bool(sandbox_audit and getattr(sandbox_audit, "dark_patterns", None))
    if has_extreme_sale:
        trust_score -= 22
        warnings.append("Quảng cáo giảm giá sâu bất thường (80%–99%) — chiêu dụ đặt cọc/mua hàng giả phổ biến.")
    if has_dark_pattern:
        trust_score -= 16
        warnings.append("Phát hiện bẫy tâm lý đếm ngược / hối thúc mua gấp (Dark Pattern).")

    # 5. Kiểm tra thông tin pháp lý & chính sách minh bạch khi có HTML
    if html_l and len(html_l) >= 200:
        has_policy = any(k in html_l for k in TRANSPARENCY_POLICY_KWS)
        has_contact = any(k in html_l for k in TRANSPARENCY_CONTACT_KWS)
        if has_policy:
            trust_score += 6
            positives.append("Trang có đề cập chính sách đổi trả / bảo hành.")
        else:
            trust_score -= 12
            warnings.append("Không thấy chính sách đổi trả/bảo hành rõ ràng trên trang.")
        if has_contact:
            trust_score += 8
            positives.append("Trang có hiển thị thông tin liên hệ / Mã số thuế / địa chỉ cửa hàng.")
        else:
            trust_score -= 14
            warnings.append("Thiếu địa chỉ cửa hàng thật, Mã số thuế hoặc dấu xác nhận Bộ Công Thương.")

    trust_score = max(0, min(100, trust_score))
    if trust_score >= 70 and not is_ecom_impersonation:
        level, label = "high", "Độ tin cậy Tốt"
        summary = "Cửa hàng có nền tảng tên miền và dấu hiệu minh bạch tốt; vẫn nên ưu tiên thanh toán COD kiểm hàng."
    elif trust_score >= 40:
        level, label = "medium", "Cần Kiểm chứng Kỹ trước khi Đặt cọc"
        summary = "Cửa hàng còn thiếu thông tin minh bạch hoặc tên miền mới — tuyệt đối không chuyển khoản cọc trước 100%."
    else:
        level, label = "low", "Độ tin cậy Thấp — Rủi ro Shop Ảo / Lừa đảo!"
        summary = "Cửa hàng xuất hiện nhiều dấu hiệu đáng báo động (nhái sàn TMĐT, giảm giá ảo, tên miền mới hoặc thiếu pháp nhân)."

    return ShopTrustResult(
        triggered=True,
        trust_score=trust_score,
        trust_level=level,
        trust_label_vi=label,
        summary_vi=summary,
        positive_signals_vi=positives,
        warning_signals_vi=warnings,
    )
