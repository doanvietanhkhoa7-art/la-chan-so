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

import asyncio
import json
import re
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

    if verdict == "dangerous":
        headline = f"NGUY HIỂM CAO ({risk_score}/100) — ĐÂY RẤT CÓ THỂ LÀ TRANG LỪA ĐẢO!"
        action = "Bác/Bạn hãy ĐÓNG NGAY trang này! Tuyệt đối KHÔNG nhập mật khẩu, KHÔNG đọc mã OTP và KHÔNG tải tệp lạ."

        if sandbox_audit and sandbox_audit.fake_captcha_clickfix_detected:
            bullets.append(
                "Trang giả mạo ô 'Tôi không phải robot' để lén cài lệnh nguy hiểm vào máy tính (chiêu thức ClickFix)."
            )
        if sandbox_audit and sandbox_audit.exfiltration_endpoints:
            bullets.append(
                "AI soi thấy trong mã nguồn trang có đoạn code lén gửi trộm mật khẩu / mã OTP ra bên ngoài qua Telegram/Webhook."
            )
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
        if ml_prediction and ml_prediction.executed and ml_prediction.ml_risk_score >= 65 and len(bullets) < 3:
            top_f = ml_prediction.top_shap_factors[0].label_vi if ml_prediction.top_shap_factors else "cấu trúc tên miền bất thường"
            bullets.append(
                f"Mô hình AI Học máy đánh giá khả năng lừa đảo tới {int(ml_prediction.phishing_probability * 100)}% (yếu tố chính: {top_f})."
            )
        if len(bullets) < 3:
            for f in risk_factors:
                if f.severity in ("danger", "warning") and f.title not in bullets:
                    bullets.append(f"{f.title}: {f.explanation}")
                    if len(bullets) >= 3:
                        break
        if not bullets:
            bullets.append("Hệ thống 5 tầng phát hiện nhiều dấu hiệu rủi ro nghiêm trọng trên đường link này.")

    elif verdict == "suspicious":
        headline = f"CẦN CẢNH GIÁC ({risk_score}/100) — CHƯA ĐỦ TIN CẬY ĐỂ NHẬP THÔNG TIN"
        action = "Hãy kiểm tra kỹ nguồn gửi hoặc bấm nút 'Gửi hỏi Con/Cháu' trước khi mở; tuyệt đối không nhập mật khẩu hay mã OTP."
        for f in risk_factors:
            if f.severity in ("danger", "warning", "info") and f.score_delta > 0:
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

    return XaiExplanation(
        engine_mode="deterministic_xai_vi",
        simple_headline_vi=headline,
        simple_bullets_vi=bullets,
        action_command_vi=action,
        speech_text_vi=speech,
        family_share_text_vi=family_share,
    )


def _call_gemini_xai_sync(
    *,
    api_key: str,
    model: str,
    thinking_level: str | None,
    payload_summary: dict[str, Any],
) -> dict[str, Any] | None:
    client = genai.Client(api_key=api_key)
    sys_inst = (
        "Bạn là trợ lý Explainable AI (XAI) thân thiện của Lá Chắn Số dành cho người dân và người lớn tuổi Việt Nam. "
        "Hãy viết giải thích tiếng Việt ngắn gọn, ấm áp, KHÔNG dùng thuật ngữ khó hiểu (như SSRF, AST, pHash, SHAP), "
        "tối đa 3 gạch đầu dòng ngắn gọn và 1 câu hướng dẫn hành động dứt khoát."
    )
    kwargs: dict[str, Any] = {
        "model": model,
        "system_instruction": sys_inst,
        "input": f"Dữ liệu tóm tắt từ 5 tầng phân tích (JSON):\n{json.dumps(payload_summary, ensure_ascii=False)}",
        "store": False,
        "response_format": _GeminiXaiSchema.model_json_schema(),
        "timeout": 12.0,
    }
    if thinking_level:
        kwargs["generation_config"] = {"thinking_level": thinking_level}
    interaction = client.interactions.create(**kwargs)
    raw = str(getattr(interaction, "output_text", "") or "").strip()
    if not raw:
        return None
    if raw.startswith("```"):
        raw = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw, flags=re.IGNORECASE).strip()
    try:
        obj = json.loads(raw)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        return None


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

    summary_in = {
        "verdict": verdict,
        "risk_score": risk_score,
        "domain": registered_domain,
        "brand_impersonation": brand_imp.brand_name if (brand_imp and brand_imp.detected) else None,
        "visual_impersonation": vision_audit.matched_brand_name if (vision_audit and vision_audit.visual_impersonation_detected) else None,
        "ml_prob": ml_prediction.phishing_probability if (ml_prediction and ml_prediction.executed) else None,
        "top_reasons": [f.title for f in risk_factors[:4]],
    }
    sys_inst = (
        "Bạn là trợ lý Explainable AI (XAI) thân thiện của Lá Chắn Số dành cho người dân và người lớn tuổi Việt Nam. "
        "Hãy viết giải thích tiếng Việt ngắn gọn, ấm áp, KHÔNG dùng thuật ngữ khó hiểu (như SSRF, AST, pHash, SHAP), "
        "tối đa 3 gạch đầu dòng ngắn gọn và 1 câu hướng dẫn hành động dứt khoát."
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
