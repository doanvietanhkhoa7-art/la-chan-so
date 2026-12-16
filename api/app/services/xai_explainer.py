"""
Tầng 5 (Cấp 7): Explainable AI (XAI) Hai Chế độ & Hỗ trợ Người cao tuổi / Gia đình:
- Dịch toàn bộ bằng chứng kỹ thuật phức tạp (Threat Intel, 37 đặc trưng, SHAP ML, Mã nguồn JS, Vision AI)
  thành tối đa 3 gạch đầu dòng tiếng Việt đời thường siêu dễ hiểu.
- Sinh sẵn kịch bản đọc giọng nói tiếng Việt (`speech_text_vi`) cho Chế độ Người cao tuổi (TTS).
- Sinh sẵn mẫu tin nhắn an toàn cho nút 1 chạm "Gửi hỏi Con/Cháu" (`family_share_text_vi`) —
  tuyệt đối KHÔNG kèm link bấm được (đã Defanged) để người thân không bấm nhầm!
- Hỗ trợ tùy chọn nâng cấp lời giải thích bằng Gemini 4 (`ai_router.py`: `gemini-3.5-flash-lite` Free / `gemini-4-neon` Paid).
"""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel

from app.core.config import settings
from app.core.gemini_client import call_gemini_json
from app.models.schemas import (
    BrandImpersonationInfo,
    MlPredictionResult,
    RiskFactor,
    RiskFusionBreakdown,
    SandboxAuditResult,
    VisionAuditResult,
    XaiExplanation,
)


class _GeminiXaiSchema(BaseModel):
    simple_headline_vi: str
    simple_bullets_vi: list[str]
    action_command_vi: str


_SEVERITY_ORDER = {"danger": 0, "warning": 1, "info": 2, "positive": 3}


def _sort_risk_factors(factors: list[RiskFactor]) -> list[RiskFactor]:
    return sorted(
        factors,
        key=lambda f: (_SEVERITY_ORDER.get(f.severity, 2), -int(f.score_delta)),
    )


def _build_local_xai(
    *,
    verdict: str,
    verdict_label: str,
    risk_score: int,
    defanged_final_url: str,
    registered_domain: str,
    brand_imp: BrandImpersonationInfo | None,
    sandbox_audit: SandboxAuditResult | None,
    vision_audit: VisionAuditResult | None,
    ml_prediction: MlPredictionResult | None,
    risk_fusion: RiskFusionBreakdown | None,
    risk_factors: list[RiskFactor],
    is_official_whitelisted: bool,
    official_brand_name: str | None,
) -> XaiExplanation:
    bullets: list[str] = []
    sorted_factors = _sort_risk_factors(risk_factors)
    has_abused_hosting = any(f.code == "ABUSED_FREE_HOSTING" for f in risk_factors)

    if verdict == "dangerous":
        headline = f"NGUY HIỂM CAO ({risk_score}/100) — ĐÂY RẤT CÓ THỂ LÀ TRANG LỪA ĐẢO!"
        action = "Bác/Bạn hãy ĐÓNG NGAY trang này! Tuyệt đối KHÔNG nhập mật khẩu, KHÔNG đọc mã OTP và KHÔNG tải tệp lạ."

        if sandbox_audit and sandbox_audit.fake_captcha_clickfix_detected:
            bullets.append(
                "Trang giả mạo ô 'Tôi không phải robot' để lén cài lệnh nguy hiểm vào máy tính (tuyệt đối không bấm Win+R hay dán lệnh)."
            )
        if sandbox_audit and sandbox_audit.bitb_detected:
            bullets.append(
                "Trang cố tình vẽ giả một khung cửa sổ đăng nhập Google/Facebook/Ngân hàng ngay bên trong trang để lừa đánh cắp mật khẩu."
            )
        if sandbox_audit and sandbox_audit.web3_drainer_detected:
            bullets.append(
                "Trang chứa mã độc đòi rút ví tiền số hoặc yêu cầu nhập 12/24 từ khôi phục ví — tuyệt đối không kết nối ví hay nhập mã!"
            )
        if sandbox_audit and sandbox_audit.exfiltration_endpoints:
            bullets.append(
                "AI soi thấy trong mã nguồn trang có đoạn code lén gửi trộm mật khẩu / mã OTP ra bên ngoài qua Telegram/Webhook."
            )
        elif sandbox_audit and sandbox_audit.form_audit_summary_vi and any(
            f.risk_level == "danger" for f in (sandbox_audit.sensitive_forms_audit or [])
        ):
            bullets.append(sandbox_audit.form_audit_summary_vi)
        if vision_audit and vision_audit.visual_impersonation_detected:
            off = ", ".join(vision_audit.matched_official_domains[:2]) or "trang chính thức"
            bullets.append(
                f"Giao diện trang này bắt chước giống hệt {vision_audit.matched_brand_name}, nhưng địa chỉ thật lại là '{registered_domain}' (trang thật phải là {off})."
            )
        elif brand_imp and brand_imp.detected and brand_imp.brand_name:
            off = ", ".join(brand_imp.official_domains[:2]) or "trang chính thức"
            bullets.append(
                f"Tên trang cố tình viết gần giống {brand_imp.brand_name} để đánh lừa mắt nhìn; địa chỉ chính thức phải là {off}."
            )
        if has_abused_hosting and len(bullets) < 3:
            bullets.append(
                "Trang này dùng dịch vụ tạo web miễn phí nhưng lại mạo danh cơ quan/ngân hàng — tổ chức uy tín không bao giờ làm vậy."
            )
        if ml_prediction and ml_prediction.executed and ml_prediction.ml_risk_score >= 65 and len(bullets) < 3:
            top_f = ml_prediction.top_shap_factors[0].label_vi if ml_prediction.top_shap_factors else "cấu trúc tên miền bất thường"
            bullets.append(
                f"Mô hình AI Học máy đánh giá khả năng lừa đảo tới {int(ml_prediction.phishing_probability * 100)}% (yếu tố chính: {top_f})."
            )
        if len(bullets) < 3:
            seen_titles: set[str] = set()
            for f in sorted_factors:
                if f.severity in ("danger", "warning") and f.title not in seen_titles:
                    seen_titles.add(f.title)
                    bullets.append(f"{f.title}: {f.explanation}")
                    if len(bullets) >= 3:
                        break
        if not bullets:
            bullets.append("Hệ thống 5 tầng phát hiện nhiều dấu hiệu rủi ro nghiêm trọng trên đường link này.")

    elif verdict == "suspicious":
        headline = f"CẦN CẢNH GIÁC ({risk_score}/100) — CHƯA ĐỦ TIN CẬY ĐỂ NHẬP THÔNG TIN"
        action = "Hãy kiểm tra kỹ nguồn gửi hoặc bấm nút 'Gửi hỏi Con/Cháu' trước khi mở; tuyệt đối không nhập mật khẩu hay mã OTP."
        seen_titles = set()
        for f in sorted_factors:
            if f.severity in ("danger", "warning", "info") and f.score_delta > 0 and f.title not in seen_titles:
                seen_titles.add(f.title)
                bullets.append(f"{f.title}.")
                if len(bullets) >= 3:
                    break
        if not bullets:
            bullets.append(f"Tên miền '{registered_domain}' có dấu hiệu bất thường cần thận trọng.")
    else:
        if is_official_whitelisted and official_brand_name:
            headline = f"AN TOÀN ({risk_score}/100) — ĐÚNG TRANG CHÍNH CHỦ {official_brand_name.upper()}"
            bullets.append(f"Địa chỉ '{registered_domain}' khớp chính xác với tên miền chính thức đã xác thực của {official_brand_name}.")
        else:
            headline = f"AN TOÀN ({risk_score}/100) — KHÔNG PHÁT HIỆN DẤU HIỆU LỪA ĐẢO"
            bullets.append(f"Trang '{registered_domain}' sạch trên cơ sở dữ liệu cảnh báo, mô hình Học máy AI và bộ soi mã nguồn.")

        if sandbox_audit and sandbox_audit.bot_gate_detected:
            bullets.append(
                f"Trang đang bật cổng bảo vệ chống bot hợp pháp ({sandbox_audit.bot_gate_provider}) — các tầng kiểm tra tên miền & chứng chỉ bảo mật đều an toàn."
            )
        else:
            bullets.append("Không phát hiện hành vi giả mạo thương hiệu hay mã độc đánh cắp thông tin.")
        action = "Có thể truy cập bình thường, nhưng luôn nhớ KHÔNG chia sẻ mã OTP cho bất kỳ ai."

    bullets = bullets[:3]

    # Kịch bản giọng nói tiếng Việt mạch lạc, tự nhiên cho người lớn tuổi
    if verdict == "dangerous":
        speech = (
            f"Cảnh báo khẩn cấp từ Lá Chắn Số! Đường link này đạt mức nguy hiểm cao, {risk_score} trên 100 điểm. "
            f"{bullets[0]} {action}"
        )
    elif verdict == "suspicious":
        speech = (
            f"Lá Chắn Số nhắc bạn cần cảnh giác với đường link này, điểm rủi ro là {risk_score} trên 100. "
            f"{bullets[0]} {action}"
        )
    else:
        speech = (
            f"Lá Chắn Số thông báo: Đường link này an toàn, điểm rủi ro chỉ {risk_score} trên 100. "
            f"{bullets[0]} {action}"
        )

    # Tin nhắn an toàn gửi hỏi Con/Cháu qua Zalo / SMS (tuyệt đối chỉ chứa Defanged URL!)
    family_share = (
        f"[HỎI Ý KIẾN GIA ĐÌNH — LÁ CHẮN SỐ]\n"
        f"Kết quả kiểm tra: {verdict_label.upper()} ({risk_score}/100 điểm)\n"
        f"Địa chỉ đã vô hiệu hóa an toàn (không bấm được): {defanged_final_url}\n"
        f"Lý do chính: {bullets[0]}\n"
        f"Con/cháu xem giúp bố mẹ/ông bà xem đường link này có nên mở không nhé!"
    )

    # Cấp 88: Giải thích phản thực (Counterfactual Explanation — "Trang cần gì để đáng tin?") cho mọi kết quả Vàng/Đỏ
    counterfactual_vi = ""
    if verdict in ("dangerous", "suspicious"):
        needs: list[str] = []
        if brand_imp and brand_imp.detected and brand_imp.official_domains:
            needs.append(f"sử dụng đúng tên miền chính thức ({', '.join(brand_imp.official_domains[:2])})")
        elif vision_audit and vision_audit.visual_impersonation_detected and vision_audit.matched_official_domains:
            needs.append(f"chạy trên tên miền chính chủ ({', '.join(vision_audit.matched_official_domains[:2])})")
        if sandbox_audit and sandbox_audit.exfiltration_endpoints:
            needs.append("loại bỏ toàn bộ mã gửi dữ liệu về Telegram/Discord/miền lạ")
        if has_abused_hosting:
            needs.append("không đặt trang đăng nhập/OTP trên nền tảng hosting miễn phí")
        if not needs:
            needs.append("có tên miền hoạt động lâu năm, chứng chỉ HTTPS hợp lệ, không yêu cầu mật khẩu/OTP bất thường và minh bạch chủ quản")
        counterfactual_vi = f"Trang cần gì để đáng tin? Trang phải {'; '.join(needs)}."

    return XaiExplanation(
        engine_mode="deterministic_xai_vi",
        simple_headline_vi=headline,
        simple_bullets_vi=bullets,
        action_command_vi=action,
        speech_text_vi=speech,
        family_share_text_vi=family_share,
        counterfactual_vi=counterfactual_vi,
    )


async def build_xai_explanation(
    *,
    verdict: str,
    verdict_label: str,
    risk_score: int,
    defanged_final_url: str,
    registered_domain: str,
    brand_imp: BrandImpersonationInfo | None,
    sandbox_audit: SandboxAuditResult | None,
    vision_audit: VisionAuditResult | None,
    ml_prediction: MlPredictionResult | None,
    risk_fusion: RiskFusionBreakdown | None,
    risk_factors: list[RiskFactor],
    is_official_whitelisted: bool,
    official_brand_name: str | None,
) -> XaiExplanation:
    local = _build_local_xai(
        verdict=verdict,
        verdict_label=verdict_label,
        risk_score=risk_score,
        defanged_final_url=defanged_final_url,
        registered_domain=registered_domain,
        brand_imp=brand_imp,
        sandbox_audit=sandbox_audit,
        vision_audit=vision_audit,
        ml_prediction=ml_prediction,
        risk_fusion=risk_fusion,
        risk_factors=risk_factors,
        is_official_whitelisted=is_official_whitelisted,
        official_brand_name=official_brand_name,
    )

    api_key = settings.gemini_api_key.strip()
    if not api_key or verdict == "safe":
        return local

    prioritized_factors = _sort_risk_factors(risk_factors)
    summary_in = {
        "verdict": verdict,
        "risk_score": risk_score,
        "domain": registered_domain,
        "sandbox_executed": bool(sandbox_audit and sandbox_audit.executed),
        "vision_executed": bool(vision_audit and vision_audit.executed),
        "brand_impersonation": brand_imp.brand_name if (brand_imp and brand_imp.detected) else None,
        "visual_impersonation": vision_audit.matched_brand_name if (vision_audit and vision_audit.visual_impersonation_detected) else None,
        "ml_prob": ml_prediction.phishing_probability if (ml_prediction and ml_prediction.executed) else None,
        "top_reasons": [f.title for f in prioritized_factors if f.severity != "positive"][:4],
    }
    sys_inst = (
        "Bạn là trợ lý Explainable AI (XAI) trung thực và thân thiện của Lá Chắn Số dành cho người dân Việt Nam. "
        "QUY TẮC TRUNG THỰC TUYỆT ĐỐI: CHỈ giải thích dựa trên dữ liệu có thật trong JSON đầu vào, TUYỆT ĐỐI KHÔNG suy diễn hay bịa đặt bằng chứng. "
        "Nếu `sandbox_executed=false` hoặc `vision_executed=false`, KHÔNG ĐƯỢC nhắc đến giao diện, ảnh chụp hay mã nguồn trang web. "
        "Nếu `brand_impersonation=null` và `visual_impersonation=null`, KHÔNG ĐƯỢC nói trang giả mạo ngân hàng hay giao diện giống thật. "
        "Viết tiếng Việt ngắn gọn, ấm áp, KHÔNG dùng thuật ngữ khó hiểu (SSRF, AST, pHash, SHAP), tối đa 3 gạch đầu dòng và 1 câu hướng dẫn hành động."
    )
    gem, gem_mode = await call_gemini_json(
        task="xai",
        system_instruction=sys_inst,
        user_text=f"Dữ liệu tóm tắt từ 5 tầng phân tích (JSON):\n{json.dumps(summary_in, ensure_ascii=False)}",
        response_schema=_GeminiXaiSchema,
        timeout_s=12.0,
    )
    if gem and gem_mode and gem.get("simple_headline_vi") and gem.get("simple_bullets_vi"):
        bullets = [str(b).strip() for b in gem["simple_bullets_vi"][:3] if str(b).strip()]
        action = str(gem.get("action_command_vi") or local.action_command_vi).strip()
        headline = str(gem["simple_headline_vi"]).strip()
        speech = f"{headline}. {' '.join(bullets[:2])} {action}"
        return XaiExplanation(
            engine_mode=gem_mode,
            simple_headline_vi=headline,
            simple_bullets_vi=bullets,
            action_command_vi=action,
            speech_text_vi=speech,
            family_share_text_vi=local.family_share_text_vi,
        )

    return local
