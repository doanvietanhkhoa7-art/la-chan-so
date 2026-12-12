"""
Bộ Định tuyến Mô hình AI 2 Chế độ (`AI_TIER=free` ↔ `AI_TIER=paid`) — Lá Chắn Số:
- Giai đoạn phát triển (`AI_TIER=free`, 0đ): sử dụng `gemini-4-hydrogen`, `gemini-3.5-flash-lite`, `gemini-3.8-flash-lite-tts`
- Chế độ Đi thi ViSEF 2027 (`AI_TIER=paid`, Flagship thông minh nhất): chỉ cần đổi đúng 1 dòng trong `api/.env`
  để tự động nâng cấp lên `gemini-4-carbon` (Code Security Audit), `gemini-4-neon` (Vision AI & XAI),
  và `gemini-3.8-flash-tts` (Giọng nói Người cao tuổi).
- Tự động ngăn chặn các model cũ đã ngừng hỗ trợ (`gemini-2.5-*`, `gemini-2.0-*`, `gemini-1.5-*`, `gemini-4-argon`).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from app.core.config import settings

AiTask = Literal["code_audit", "vision", "xai", "tts"]
AiTier = Literal["free", "paid"]

DEPRECATED_PREFIXES = (
    "gemini-1.5",
    "gemini-2.0",
    "gemini-2.5",
    "gemini-3-pro",
    "gemini-4-argon",
)


@dataclass(frozen=True)
class ModelProfile:
    task: AiTask
    tier: AiTier
    model: str
    thinking_level: str | None
    max_output_tokens: int | None
    note: str
    was_overridden: bool = False
    deprecation_warning: str | None = None


_TIER_MATRIX: dict[AiTier, dict[AiTask, ModelProfile]] = {
    "free": {
        "code_audit": ModelProfile(
            task="code_audit",
            tier="free",
            model="gemini-4-hydrogen",
            thinking_level="low",
            max_output_tokens=32768,
            note="Chế độ Free Tier (0đ): Gemini 4 Hydrogen (thinking_level=low) cân bằng tốc độ & kiểm toán mã nguồn.",
        ),
        "vision": ModelProfile(
            task="vision",
            tier="free",
            model="gemini-4-hydrogen",
            thinking_level="low",
            max_output_tokens=32768,
            note="Chế độ Free Tier (0đ): Gemini 4 Hydrogen đa phương thức đối chiếu giao diện giả mạo.",
        ),
        "xai": ModelProfile(
            task="xai",
            tier="free",
            model="gemini-3.5-flash-lite",
            thinking_level=None,
            max_output_tokens=16384,
            note="Chế độ Free Tier (0đ): Gemini 3.5 Flash-Lite siêu nhanh, tiết kiệm hạn mức miễn phí.",
        ),
        "tts": ModelProfile(
            task="tts",
            tier="free",
            model="gemini-3.8-flash-lite-tts",
            thinking_level=None,
            max_output_tokens=None,
            note="Chế độ Free Tier: Gemini 3.8 Flash-Lite TTS (kèm fallback Web Speech API 0đ trên trình duyệt).",
        ),
    },
    "paid": {
        "code_audit": ModelProfile(
            task="code_audit",
            tier="paid",
            model="gemini-4-carbon",
            thinking_level="high",
            max_output_tokens=32768,
            note="Chế độ Đi Thi (Paid Flagship): Gemini 4 Carbon — model suy luận sâu mạnh nhất cho kiểm toán bảo mật & mã nguồn.",
        ),
        "vision": ModelProfile(
            task="vision",
            tier="paid",
            model="gemini-4-neon",
            thinking_level="high",
            max_output_tokens=32768,
            note="Chế độ Đi Thi (Paid Flagship): Gemini 4 Neon — trí tuệ cấp Frontier + hoàn thành siêu nhanh cho Vision AI.",
        ),
        "xai": ModelProfile(
            task="xai",
            tier="paid",
            model="gemini-4-neon",
            thinking_level="medium",
            max_output_tokens=32768,
            note="Chế độ Đi Thi (Paid Flagship): Gemini 4 Neon giải thích tiếng Việt sắc bén & phân tích thao túng tâm lý.",
        ),
        "tts": ModelProfile(
            task="tts",
            tier="paid",
            model="gemini-3.8-flash-tts",
            thinking_level=None,
            max_output_tokens=None,
            note="Chế độ Đi Thi (Paid Flagship): Gemini 3.8 Flash TTS giọng đọc tiếng Việt truyền cảm cho người cao tuổi.",
        ),
    },
}


def _sanitize_model_id(raw_model: str, fallback: str) -> tuple[str, str | None]:
    cleaned = raw_model.strip()
    lower = cleaned.lower()
    for dep in DEPRECATED_PREFIXES:
        if lower.startswith(dep):
            return (
                fallback,
                f"Model '{cleaned}' đã cũ/ngừng hỗ trợ — tự động chuyển sang '{fallback}'.",
            )
    return cleaned, None


def get_active_tier() -> AiTier:
    raw = str(settings.ai_tier or "free").strip().lower()
    return "paid" if raw == "paid" else "free"


def get_model_profile(task: AiTask) -> ModelProfile:
    tier = get_active_tier()
    base = _TIER_MATRIX[tier][task]

    override_map: dict[AiTask, str] = {
        "code_audit": settings.ai_code_model_override,
        "vision": settings.ai_vision_model_override,
        "xai": settings.ai_xai_model_override,
        "tts": settings.ai_tts_model_override,
    }
    raw_override = (override_map.get(task) or "").strip()
    if not raw_override:
        return base

    safe_model, warning = _sanitize_model_id(raw_override, base.model)
    # Gemini 4 Carbon hỗ trợ thinking_level tối đa "high" (không dùng "xhigh")
    t_level = base.thinking_level
    if safe_model == "gemini-4-carbon" and t_level == "xhigh":
        t_level = "high"

    return ModelProfile(
        task=task,
        tier=tier,
        model=safe_model,
        thinking_level=t_level,
        max_output_tokens=base.max_output_tokens,
        note=f"Ghi đè thủ công qua biến môi trường ({safe_model}).",
        was_overridden=True,
        deprecation_warning=warning,
    )


def get_ai_runtime_status() -> dict:
    """Trả về trạng thái cấu hình AI hiện tại (tuyệt đối KHÔNG bao gồm giá trị API key)."""
    tier = get_active_tier()
    gemini_configured = bool(settings.gemini_api_key.strip())
    tasks: tuple[AiTask, ...] = ("code_audit", "vision", "xai", "tts")

    active_models = {}
    paid_upgrade_preview = {}
    for t in tasks:
        prof = get_model_profile(t)
        active_models[t] = {
            "model": prof.model,
            "thinking_level": prof.thinking_level,
            "note": prof.note,
            "was_overridden": prof.was_overridden,
            "deprecation_warning": prof.deprecation_warning,
        }
        paid_prof = _TIER_MATRIX["paid"][t]
        paid_upgrade_preview[t] = {
            "model": paid_prof.model,
            "thinking_level": paid_prof.thinking_level,
        }

    if not gemini_configured:
        mode_label = "AI Cục bộ (Chưa gắn GEMINI_API_KEY)"
    elif tier == "paid":
        mode_label = f"CHẾ ĐỘ ĐI THI (PAID): {active_models['code_audit']['model']} + {active_models['vision']['model']}"
    else:
        mode_label = f"Chế độ Phát triển (FREE): {active_models['code_audit']['model']}"

    from app.core.gemini_client import gemini_health

    return {
        "ai_tier": tier,
        "gemini_configured": gemini_configured,
        "mode_label": mode_label,
        "health": gemini_health.snapshot(),
        "active_models": active_models,
        "paid_exam_models": paid_upgrade_preview,
        "optional_threat_apis": {
            "google_safe_browsing": bool(settings.google_safe_browsing_api_key.strip()),
            "virustotal": bool(settings.virustotal_api_key.strip()),
        },
        "how_to_upgrade_for_exam": "Bật Billing trên Google AI Studio và đổi AI_TIER=paid trong api/.env rồi khởi động lại server.",
    }
