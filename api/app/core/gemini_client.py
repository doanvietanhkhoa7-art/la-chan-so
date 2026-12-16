"""
Trình gọi thống nhất SDK chính thức `google-genai >= 3.8.0` (Interactions API) cho Lá Chắn Số:
- Hỗ trợ đồng bộ cả 2 chế độ:
  * `AI_TIER=free` (0đ — Google AI Studio): `gemini-4-hydrogen` (Code/Vision/OCR) & `gemini-3.5-flash-lite` (XAI)
  * `AI_TIER=paid` (Đi thi ViSEF 2027): `gemini-4-carbon` & `gemini-4-neon`
- Trích xuất an toàn `output_text` (kèm fallback duyệt `steps`/`outputs`) và bóc tách JSON Schema
- Lưu trạng thái lần gọi gần nhất (`last_call_status`, `last_error_summary` — TUYỆT ĐỐI không lộ API key)
- Cung cấp hàm `ping_gemini_connection()` phục vụ nút "⚡ Kiểm tra kết nối Gemini" 1 chạm trên giao diện
"""

from __future__ import annotations

import asyncio
import base64
import json
import re
import threading
import time
from datetime import datetime, timezone
from typing import Any

from google import genai
from pydantic import BaseModel

from app.core.ai_router import AiTask, get_model_profile
from app.core.config import settings
from app.services.pii_redactor import redact_sensitive_text


class _GeminiHealthState:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.last_status: str = "untested"  # untested | ok | unconfigured | error | circuit_open
        self.last_model: str | None = None
        self.last_error: str | None = None
        self.last_checked_at: str | None = None
        self.total_calls: int = 0
        self.total_errors: int = 0
        self.consecutive_errors: int = 0
        self.circuit_open_until: float = 0.0
        self.circuit_trips: int = 0

    def is_circuit_open(self) -> bool:
        with self._lock:
            return time.monotonic() < self.circuit_open_until

    def record_ok(self, model: str) -> None:
        with self._lock:
            self.last_status = "ok"
            self.last_model = model
            self.last_error = None
            self.last_checked_at = datetime.now(timezone.utc).isoformat()
            self.total_calls += 1
            self.consecutive_errors = 0
            self.circuit_open_until = 0.0

    def record_error(self, model: str, err: str) -> None:
        with self._lock:
            self.last_status = "error"
            self.last_model = model
            self.last_error = err[:240]
            self.last_checked_at = datetime.now(timezone.utc).isoformat()
            self.total_calls += 1
            self.total_errors += 1
            self.consecutive_errors += 1
            if self.consecutive_errors >= 3:
                self.circuit_open_until = time.monotonic() + 60.0
                self.circuit_trips += 1
                self.last_status = "circuit_open"

    def reset_circuit(self) -> None:
        with self._lock:
            self.consecutive_errors = 0
            self.circuit_open_until = 0.0
            if self.last_status == "circuit_open":
                self.last_status = "untested"

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            configured = bool(settings.gemini_api_key.strip())
            circuit_open = time.monotonic() < self.circuit_open_until
            return {
                "gemini_configured": configured,
                "last_status": "circuit_open" if circuit_open else (self.last_status if configured else "unconfigured"),
                "last_model": self.last_model,
                "last_error": self.last_error if configured else None,
                "last_checked_at": self.last_checked_at,
                "total_calls": self.total_calls,
                "total_errors": self.total_errors,
                "consecutive_errors": self.consecutive_errors,
                "circuit_open": circuit_open,
                "circuit_trips": self.circuit_trips,
            }


gemini_health = _GeminiHealthState()


def extract_interaction_text(interaction: Any) -> str:
    """Đọc an toàn văn bản trả về từ `Interaction` của `google-genai 3.9+`."""
    direct = getattr(interaction, "output_text", None)
    if isinstance(direct, str) and direct.strip():
        return direct.strip()

    # Fallback đọc từ danh sách `steps` hoặc `outputs` nếu model trả cấu trúc nhiều phần
    for attr in ("steps", "outputs"):
        items = getattr(interaction, attr, None)
        if not items:
            continue
        chunks: list[str] = []
        for item in items:
            txt = getattr(item, "text", None)
            if isinstance(txt, str) and txt.strip():
                chunks.append(txt.strip())
            content = getattr(item, "content", None)
            if isinstance(content, list):
                for part in content:
                    pt = getattr(part, "text", None)
                    if isinstance(pt, str) and pt.strip():
                        chunks.append(pt.strip())
        if chunks:
            return "\n".join(chunks).strip()
    return ""


def parse_json_object(raw_text: str) -> dict[str, Any] | None:
    cleaned = (raw_text or "").strip()
    if not cleaned:
        return None
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", cleaned, flags=re.IGNORECASE).strip()
    try:
        obj = json.loads(cleaned)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", cleaned, flags=re.DOTALL)
        if not m:
            return None
        try:
            obj = json.loads(m.group(0))
            return obj if isinstance(obj, dict) else None
        except json.JSONDecodeError:
            return None


def _friendly_gemini_error(exc: Exception) -> str:
    msg = str(exc)
    low = msg.lower()
    if "api_key_invalid" in low or "api key not valid" in low or "401" in low or "403" in low:
        return "GEMINI_API_KEY không hợp lệ hoặc đã bị thu hồi. Hãy kiểm tra lại khóa tại Google AI Studio."
    if "429" in low or "quota" in low or "resource_exhausted" in low or "rate limit" in low:
        return "Đang chạm giới hạn tốc độ Free Tier (HTTP 429) — hệ thống đã tự động dùng bộ phân tích cục bộ an toàn."
    if "timeout" in low or "timed out" in low:
        return "Kết nối tới Gemini API quá thời gian chờ — đã tự động dùng bộ phân tích cục bộ."
    return f"Lỗi kết nối Gemini API ({type(exc).__name__}): {msg[:160]}"


def _call_interactions_sync(
    *,
    api_key: str,
    model: str,
    thinking_level: str | None,
    system_instruction: str,
    input_payload: Any,
    response_schema: type[BaseModel] | None,
    timeout_s: float,
) -> str:
    client = genai.Client(api_key=api_key)
    kwargs: dict[str, Any] = {
        "model": model,
        "system_instruction": system_instruction,
        "input": input_payload,
        "store": False,
        "timeout": timeout_s,
    }
    if response_schema is not None:
        kwargs["response_format"] = response_schema.model_json_schema()
    if thinking_level:
        kwargs["generation_config"] = {"thinking_level": thinking_level}

    interaction = client.interactions.create(**kwargs)
    return extract_interaction_text(interaction)


async def call_gemini_json(
    *,
    task: AiTask,
    system_instruction: str,
    user_text: str,
    response_schema: type[BaseModel],
    image_bytes: bytes | None = None,
    image_mime: str = "image/webp",
    timeout_s: float = 24.0,
) -> tuple[dict[str, Any] | None, str | None]:
    """
    Gọi Gemini 4 Interactions API trả về `(parsed_json, engine_mode_str)`.
    Nếu chưa gắn key hoặc gặp lỗi/timeout => trả `(None, None)` và ghi nhận trạng thái chẩn đoán.
    """
    api_key = settings.gemini_api_key.strip()
    if not api_key:
        return None, None
    # Cấp 83: Circuit Breaker chống sập — khi Gemini lỗi 3 lần liên tiếp, tạm ngắt 60s chuyển thẳng AI cục bộ (0% lỗi 500)
    if gemini_health.is_circuit_open():
        return None, None

    # Cấp 81: Tự che mật khẩu/OTP/token/JWT trước khi gửi sang Gemini AI
    safe_user_text = redact_sensitive_text(user_text)

    profile = get_model_profile(task)
    if image_bytes:
        b64 = base64.b64encode(image_bytes).decode("ascii")
        input_payload: Any = [
            {"type": "text", "text": safe_user_text},
            {"type": "image", "data": b64, "mime_type": image_mime},
        ]
    else:
        input_payload = safe_user_text

    try:
        raw_text = await asyncio.wait_for(
            asyncio.to_thread(
                _call_interactions_sync,
                api_key=api_key,
                model=profile.model,
                thinking_level=profile.thinking_level,
                system_instruction=system_instruction,
                input_payload=input_payload,
                response_schema=response_schema,
                timeout_s=timeout_s,
            ),
            timeout=timeout_s + 2.0,
        )
        parsed = parse_json_object(raw_text)
        if parsed:
            gemini_health.record_ok(profile.model)
            return parsed, f"gemini_{profile.tier}:{profile.model}"
        gemini_health.record_error(profile.model, "Phản hồi Gemini không đúng định dạng JSON.")
        return None, None
    except Exception as exc:
        gemini_health.record_error(profile.model, _friendly_gemini_error(exc))
        return None, None


class _PingSchema(BaseModel):
    status: str
    message_vi: str


async def ping_gemini_connection() -> dict[str, Any]:
    """Kiểm thử nhanh kết nối `GEMINI_API_KEY` (tốn < 20 token) phục vụ nút Test trên Web UI."""
    api_key = settings.gemini_api_key.strip()
    profile = get_model_profile("xai")
    if not api_key:
        return {
            "ok": False,
            "configured": False,
            "tier": profile.tier,
            "model": profile.model,
            "latency_ms": 0,
            "message_vi": (
                "Chưa gắn GEMINI_API_KEY trong file api/.env. "
                "Lấy khóa miễn phí 0đ tại https://aistudio.google.com/apikey rồi dán vào dòng GEMINI_API_KEY=\"...\" và khởi động lại máy chủ."
            ),
        }

    t0 = time.perf_counter()
    try:
        raw = await asyncio.wait_for(
            asyncio.to_thread(
                _call_interactions_sync,
                api_key=api_key,
                model=profile.model,
                thinking_level=None,
                system_instruction="Trả về JSON gồm status='ok' và message_vi ngắn gọn xác nhận kết nối thành công.",
                input_payload="Ping kiểm tra kết nối Lá Chắn Số.",
                response_schema=_PingSchema,
                timeout_s=12.0,
            ),
            timeout=14.0,
        )
        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        parsed = parse_json_object(raw)
        if parsed:
            gemini_health.record_ok(profile.model)
            return {
                "ok": True,
                "configured": True,
                "tier": profile.tier,
                "model": profile.model,
                "latency_ms": elapsed_ms,
                "message_vi": f"Kết nối Gemini API ({profile.tier.upper()} · {profile.model}) thành công trong {elapsed_ms} ms!",
            }
        err = "Đã kết nối nhưng không đọc được JSON phản hồi từ Gemini."
        gemini_health.record_error(profile.model, err)
        return {
            "ok": False,
            "configured": True,
            "tier": profile.tier,
            "model": profile.model,
            "latency_ms": elapsed_ms,
            "message_vi": err,
        }
    except Exception as exc:
        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        err_vi = _friendly_gemini_error(exc)
        gemini_health.record_error(profile.model, err_vi)
        return {
            "ok": False,
            "configured": True,
            "tier": profile.tier,
            "model": profile.model,
            "latency_ms": elapsed_ms,
            "message_vi": err_vi,
        }
