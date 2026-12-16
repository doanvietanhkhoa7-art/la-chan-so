"""
Động cơ Hợp nhất Trọng số Động 5 Tầng (5-Layer Dynamic Risk Fusion Engine — Cấp 6):
- Hợp nhất minh bạch điểm rủi ro từ cả 4 tầng phân tích (đầu vào cho Tầng 5 XAI):
  * Tầng 1 (`layer1_threat_infra`): Threat Intelligence + SSL/TLS + RDAP Domain Age + Redirect + IP/Punycode
  * Tầng 2 (`layer2_url_ml`): Kết hợp Mô hình Học máy Zero-Day (LightGBM/XGBoost + SHAP) & Bộ Giải phẫu 37 Đặc trưng + 244 Thương hiệu VN
  * Tầng 3–4 (`layer3_4_sandbox_code`): Hộp cát Playwright & Tác nhân AI Kiểm toán Mã nguồn HTML/JS/Mạng
  * Tầng 4 (`layer4_vision`): Thị giác Máy tính Đa phương thức (Vision AI + Kho 57 Thương hiệu Chính chủ)
- Tự động phân bổ lại trọng số khi Hộp cát không chạy hoặc bị cổng chống bot hợp pháp (Cloudflare/reCAPTCHA) giới hạn!
- Áp dụng **Luật Phủ quyết An toàn (Safety Veto Rules)** để tín hiệu độc hại chắc chắn không bao giờ bị pha loãng bởi điểm trung bình.
"""

from __future__ import annotations

from app.models.schemas import (
    BrandImpersonationInfo,
    MlPredictionResult,
    RiskFusionBreakdown,
    SandboxAuditResult,
    VisionAuditResult,
)


def fuse_five_layers(
    *,
    layer1_score: int,
    level2_heuristic_score: int,
    ml_prediction: MlPredictionResult | None,
    sandbox_audit: SandboxAuditResult | None,
    vision_audit: VisionAuditResult | None,
    has_threat_intel_match: bool,
    ssrf_redirect_blocked: bool,
    brand_imp: BrandImpersonationInfo,
    domain_age_days: int | None,
    is_official_whitelisted: bool,
    is_trusted_vn_inst: bool,
    abused_free_hosting_brand: str | None = None,
) -> RiskFusionBreakdown:
    l1 = max(0, min(100, int(layer1_score)))

    # Xác định khả dụng của Tầng 3–4 (Sandbox Code) & Tầng 4 (Vision AI)
    sandbox_usable = bool(sandbox_audit and sandbox_audit.executed and not sandbox_audit.bot_gate_detected)
    vision_usable = bool(vision_audit and vision_audit.executed)

    l34 = max(0, min(100, int(sandbox_audit.code_risk_score))) if sandbox_usable and sandbox_audit else 0
    l4v = max(0, min(100, int(vision_audit.visual_risk_score))) if vision_usable and vision_audit else 0

    # Hợp nhất Tầng 2: Heuristic Giải phẫu URL + Xác suất Học máy Zero-Day (LightGBM/XGBoost)
    # Cấp 85 Hiệu chuẩn: Nếu Hộp cát đã soi mã nguồn/DOM hoàn toàn sạch (l34=0, l4v=0), l1=0, 0 giả mạo & 0 hosting bị lạm dụng,
    # thì chỉ riêng vài dấu gạch ngang trên dự án học sinh (level2_heuristic_score <= 20) KHÔNG đủ kích hoạt ML báo nhầm!
    sandbox_verified_clean_hard_neg = bool(
        sandbox_usable
        and l34 == 0
        and l4v == 0
        and l1 == 0
        and not brand_imp.detected
        and not has_threat_intel_match
        and not abused_free_hosting_brand
        and level2_heuristic_score <= 20
    )
    has_corroborating_url_signal = bool(
        (level2_heuristic_score >= 15 and not sandbox_verified_clean_hard_neg)
        or l1 >= 15
        or brand_imp.detected
        or (domain_age_days is not None and domain_age_days < 90)
    )
    if ml_prediction and ml_prediction.executed:
        l2_blend = int(round(0.55 * ml_prediction.ml_risk_score + 0.45 * level2_heuristic_score))
        if level2_heuristic_score >= 70:
            l2 = max(l2_blend, level2_heuristic_score)
        elif (
            ml_prediction.ml_risk_score >= 82
            and has_corroborating_url_signal
            and not is_official_whitelisted
            and not is_trusted_vn_inst
        ):
            l2 = max(l2_blend, int(round(0.80 * ml_prediction.ml_risk_score + 0.20 * level2_heuristic_score)))
        elif (not has_corroborating_url_signal and level2_heuristic_score == 0) or sandbox_verified_clean_hard_neg:
            # Chống báo nhầm (FP) do thiên lệch độ dài path/dấu gạch (tên miền .vn hoặc dự án học sinh github.io sạch)
            l2 = min(24, int(round(0.24 * ml_prediction.ml_risk_score)))
        else:
            l2 = l2_blend
    else:
        l2 = max(0, min(100, int(level2_heuristic_score)))

    # Phân bổ trọng số động theo độ đầy đủ tín hiệu
    if sandbox_usable and vision_usable:
        weights = {"L1_Threat_Infra": 0.25, "L2_URL_ML": 0.30, "L3_4_Sandbox_Code": 0.30, "L4_Vision_AI": 0.15}
    elif sandbox_usable:
        weights = {"L1_Threat_Infra": 0.28, "L2_URL_ML": 0.37, "L3_4_Sandbox_Code": 0.35, "L4_Vision_AI": 0.0}
    else:
        # Trang chết DNS hoặc đang bật Cloudflare CAPTCHA hợp pháp => dồn 100% trọng số sang Tầng 1 & Tầng 2 ML!
        weights = {"L1_Threat_Infra": 0.45, "L2_URL_ML": 0.55, "L3_4_Sandbox_Code": 0.0, "L4_Vision_AI": 0.0}

    weighted_base = int(
        round(
            weights["L1_Threat_Infra"] * l1
            + weights["L2_URL_ML"] * l2
            + weights["L3_4_Sandbox_Code"] * l34
            + weights["L4_Vision_AI"] * l4v
        )
    )

    # Tránh pha loãng khi 1 tầng phân tích phát hiện dấu hiệu nghi ngờ rõ rệt dù tầng khác = 0
    # (Ví dụ: URL trông trung tính => L1=0, L2=0 nhưng L34=45 hoặc L2=55 khi L1=0)
    fused = max(
        weighted_base,
        int(round(0.85 * l1)),
        int(round(0.85 * l2)),
        int(round(0.90 * l34)),
        int(round(0.90 * l4v)),
    )

    # --- Các Luật Phủ quyết An toàn (Safety Veto Rules) ---
    veto_triggered = False
    veto_reason: str | None = None

    has_clickfix = bool(sandbox_audit and sandbox_audit.fake_captcha_clickfix_detected)
    has_exfil = bool(sandbox_audit and sandbox_audit.exfiltration_endpoints)
    has_pi = bool(sandbox_audit and sandbox_audit.prompt_injection_detected)
    has_bitb = bool(sandbox_audit and sandbox_audit.bitb_detected)
    has_web3 = bool(sandbox_audit and sandbox_audit.web3_drainer_detected)
    has_kit_match = bool(
        sandbox_audit
        and sandbox_audit.phishing_kit_match
        and sandbox_audit.phishing_kit_match.matched
    )
    has_visual_imp = bool(vision_audit and vision_audit.visual_impersonation_detected)

    if has_threat_intel_match:
        fused = max(fused, 94)
        veto_triggered = True
        veto_reason = "Veto Tầng 1: Trùng khớp trực tiếp cơ sở dữ liệu cảnh báo mối đe dọa."
    elif ssrf_redirect_blocked:
        fused = max(fused, 92)
        veto_triggered = True
        veto_reason = "Veto Bảo mật: Phát hiện chuyển hướng tấn công SSRF vào mạng nội bộ."
    elif has_clickfix:
        fused = max(fused, 95)
        veto_triggered = True
        veto_reason = "Veto Tầng 4: Phát hiện tấn công Fake CAPTCHA (ClickFix PowerShell/MSHTA)."
    elif has_exfil:
        fused = max(fused, 93)
        veto_triggered = True
        veto_reason = "Veto Tầng 4: Phát hiện mã độc tuồn dữ liệu người dùng ra Telegram/Webhook ngoài."
    elif has_bitb:
        fused = max(fused, 92)
        veto_triggered = True
        veto_reason = "Veto Tầng 4 (Cấp 24): Phát hiện cửa sổ đăng nhập giả trong trang (Browser-in-the-Browser)."
    elif has_web3:
        fused = max(fused, 92)
        veto_triggered = True
        veto_reason = "Veto Tầng 4 (Cấp 25): Phát hiện mã độc rút ví tiền số Web3 hoặc đòi 12/24 từ khôi phục (Seed Phrase)."
    elif has_pi:
        fused = max(fused, 86)
        veto_triggered = True
        veto_reason = "Veto Tầng 4: Phát hiện tấn công Prompt Injection cố tình thao túng AI kiểm toán."
    elif has_visual_imp:
        fused = max(fused, 90)
        veto_triggered = True
        veto_reason = (
            f"Veto Tầng 4 (Vision AI): Giao diện giả mạo thương hiệu {vision_audit.matched_brand_name} "
            "trên tên miền không chính chủ."
        )
    elif has_kit_match and not is_official_whitelisted and not is_trusted_vn_inst:
        kit_name = sandbox_audit.phishing_kit_match.kit_name_vi if sandbox_audit and sandbox_audit.phishing_kit_match else "Phishing Kit"
        fused = max(fused, 88)
        veto_triggered = True
        veto_reason = f"Veto Tầng 4 (Cấp 23 SimHash): Khớp cấu trúc mã nguồn {kit_name}."
    elif brand_imp.detected and brand_imp.confidence >= 0.85:
        floor = 92 if (domain_age_days is not None and domain_age_days < 30) else 78
        fused = max(fused, floor)
        veto_triggered = True
        veto_reason = f"Veto Tầng 2: Phát hiện giả mạo thương hiệu {brand_imp.brand_name} ({brand_imp.technique_label_vi})."
    elif abused_free_hosting_brand and not is_official_whitelisted and not is_trusted_vn_inst:
        fused = max(fused, 82)
        veto_triggered = True
        veto_reason = (
            f"Veto Cấp 17: Ký sinh nền tảng lưu trữ/tạo form miễn phí giả mạo thương hiệu {abused_free_hosting_brand} "
            "kèm từ khóa nhạy cảm (OTP/đăng nhập)."
        )
    elif sandbox_usable and l34 >= 65:
        fused = max(fused, 82)
        veto_triggered = True
        veto_reason = "Veto Tầng 4: Mã nguồn chứa hành vi tấn công trình duyệt nghiêm trọng (Clickjacking/Cloaking/APK/Prompt Injection)."

    # Bảo chứng tên miền chính chủ VN (trừ khi phát hiện mã độc chủ động hoặc bị compromise trong blacklist)
    has_active_code_threat = has_exfil or has_pi or has_clickfix or has_bitb or has_web3
    if (
        (is_official_whitelisted or is_trusted_vn_inst)
        and not has_threat_intel_match
        and not ssrf_redirect_blocked
        and not has_active_code_threat
        and not has_visual_imp
    ):
        fused = min(fused, 10)
        if is_trusted_vn_inst and l34 == 0 and l1 <= 10:
            fused = 0
        veto_triggered = False
        veto_reason = None

    final_score = max(0, min(100, fused))
    return RiskFusionBreakdown(
        layer1_threat_infra_score=l1,
        layer2_url_ml_score=l2,
        layer3_4_sandbox_code_score=l34,
        layer4_vision_score=l4v,
        applied_weights=weights,
        weighted_base_score=max(0, min(100, weighted_base)),
        veto_triggered=veto_triggered,
        veto_reason_vi=veto_reason,
        final_fused_score=final_score,
    )
