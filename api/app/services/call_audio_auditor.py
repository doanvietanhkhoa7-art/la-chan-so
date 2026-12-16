"""
Cấp 43 (🛡️) — Phân tích Ghi âm / Nội dung Cuộc gọi Lừa đảo Tiếng Việt:
- Hỗ trợ tải tệp ghi âm cuộc gọi (`.mp3`, `.wav`, `.m4a`, `.ogg`, `.webm`, ≤ 10 MB) — khi có `GEMINI_API_KEY`
  tự động chuyển âm thanh thành văn bản tiếng Việt bằng Gemini Multimodal Audio (0 cài Whisper nặng RAM).
- Đồng thời hỗ trợ dán trực tiếp lời thoại cuộc gọi hoặc chọn 3 kịch bản mẫu mô phỏng.
- Bắt 8 kịch bản gọi điện lừa đảo phổ biến nhất tại Việt Nam:
  1. Giả Công an / Cảnh sát hình sự
  2. Giả Viện kiểm sát / Tòa án
  3. Giả Điện lực EVN / Cấp nước
  4. Giả Shipper giao hàng / Chuyển nhầm hội viên
  5. Giả Cán bộ Thuế / CSGT Phạt nguội
  6. Giả Cán bộ Phường cập nhật VNeID (.apk)
  7. Giả Nhân viên Ngân hàng đòi OTP / Hủy thẻ
  8. Giả Người thân / Thầy cô báo cấp cứu đòi chuyển tiền gấp
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel

from app.core.config import settings
from app.core.gemini_client import call_gemini_json

MAX_CALL_AUDIO_BYTES = 10 * 1024 * 1024


@dataclass(frozen=True)
class _CallRule:
    id: str
    title_vi: str
    weight: int
    tactic_vi: str
    keywords: tuple[str, ...]
    min_hits: int
    advice_vi: str


CALL_SCAM_RULES: tuple[_CallRule, ...] = (
    _CallRule(
        id="call_fake_police",
        title_vi="Cuộc gọi giả danh Công an / Cảnh sát điều tra dọa liên quan vụ án",
        weight=78,
        tactic_vi="Đe dọa pháp lý & Cô lập (cấm kể người nhà)",
        keywords=("công an", "cục cảnh sát", "rửa tiền", "ma túy", "lệnh bắt", "tạm giữ tài sản", "chứng minh trong sạch", "giữ bí mật điều tra", "không được nói với ai", "chuyển tiền vào tài khoản"),
        min_hits=2,
        advice_vi="Cúp máy ngay! Cơ quan Công an KHÔNG làm việc, không lấy lời khai và không yêu cầu chuyển tiền xác minh qua điện thoại.",
    ),
    _CallRule(
        id="call_fake_prosecutor_court",
        title_vi="Cuộc gọi giả Viện kiểm sát / Tòa án gửi lệnh triệu tập khẩn cấp",
        weight=76,
        tactic_vi="Dọa phong tỏa tài sản / phát lệnh truy nã",
        keywords=("viện kiểm sát", "tòa án nhân dân", "lệnh triệu tập", "lệnh bắt tạm giam", "phong tỏa tài khoản", "hồ sơ vụ án", "gọi video zalo"),
        min_hits=2,
        advice_vi="Cúp máy ngay! Mọi giấy triệu tập của Viện kiểm sát/Tòa án đều gửi trực tiếp bằng văn bản có dấu đỏ qua Công an địa phương.",
    ),
    _CallRule(
        id="call_fake_evn_utility",
        title_vi="Cuộc gọi giả nhân viên Điện lực EVN / Cấp nước dọa cắt điện trong 2 giờ",
        weight=74,
        tactic_vi="Hù dọa cắt điện/nước gấp để ép cài app giả",
        keywords=("điện lực", "evn", "cắt điện", "tiền điện", "trong vòng 2 giờ", "sau 2 giờ", "chưa đóng tiền điện", "kết bạn zalo", "cài app điện lực"),
        min_hits=2,
        advice_vi="Cúp máy và kiểm tra hóa đơn trên app CSKH EVN chính thức hoặc gọi tổng đài 1900 1909 / 1900 1288.",
    ),
    _CallRule(
        id="call_fake_shipper",
        title_vi="Cuộc gọi giả Shipper giao hàng hoặc báo chuyển nhầm kích hoạt gói hội viên",
        weight=72,
        tactic_vi="Tạo cảm giác vội vàng, ép chuyển khoản trước hoặc bấm link hủy",
        keywords=("shipper", "giao hàng", "chuyển khoản trước", "đơn hàng", "hội viên", "tự động trừ tiền", "mỗi tháng", "bấm vào link", "hủy gói"),
        min_hits=2,
        advice_vi="Không chuyển khoản trước khi chưa tận tay kiểm tra hàng và tuyệt đối không bấm link 'hủy gói hội viên shipper'!",
    ),
    _CallRule(
        id="call_fake_tax_csgt",
        title_vi="Cuộc gọi giả Cán bộ Thuế / CSGT báo hoàn thuế hoặc phạt nguội giao thông",
        weight=72,
        tactic_vi="Mạo danh cơ quan Thuế/CSGT dụ cài eTax giả hoặc nộp phạt nóng",
        keywords=("cán bộ thuế", "tổng cục thuế", "chi cục thuế", "hoàn thuế", "phạt nguội", "cảnh sát giao thông", "nộp phạt ngay", "tải ứng dụng thuế", "etax"),
        min_hits=2,
        advice_vi="Tra cứu trực tiếp trên gdt.gov.vn hoặc csgt.vn; không bao giờ cài ứng dụng theo hướng dẫn qua điện thoại lạ.",
    ),
    _CallRule(
        id="call_fake_vneid",
        title_vi="Cuộc gọi giả Cán bộ Phường yêu cầu cập nhật VNeID mức 2 qua link Zalo",
        weight=78,
        tactic_vi="Dụ cài file .apk giả VNeID đánh cắp quyền điều khiển máy",
        keywords=("cán bộ phường", "công an xã", "vneid", "định danh mức 2", "đồng bộ dữ liệu", "tải file", ".apk", "kết bạn zalo", "cập nhật căn cước"),
        min_hits=2,
        advice_vi="Việc kích hoạt định danh mức 2 chỉ thực hiện trực tiếp tại trụ sở Công an phường/xã — TUYỆT ĐỐI không cài .apk từ Zalo!",
    ),
    _CallRule(
        id="call_fake_bank_otp",
        title_vi="Cuộc gọi giả Nhân viên Ngân hàng dụ đọc mã OTP / Hủy thẻ tín dụng / Nâng hạn mức",
        weight=76,
        tactic_vi="Đọc đúng 1 phần thông tin cá nhân để lấy lòng tin rồi xin mã OTP",
        keywords=("nhân viên ngân hàng", "mã otp", "đọc mã", "hủy thẻ tín dụng", "phí thường niên", "nâng hạn mức", "sinh trắc học", "số cvv", "mặt sau thẻ"),
        min_hits=2,
        advice_vi="Ngân hàng KHÔNG BAO GIỜ hỏi mã OTP, mật khẩu hay 3 số CVV mặt sau thẻ! Cúp máy và gọi lại số tổng đài in sau thẻ.",
    ),
    _CallRule(
        id="call_fake_emergency_family",
        title_vi="Cuộc gọi giả Thầy cô / Bác sĩ / Người thân báo tai nạn cấp cứu đòi chuyển tiền gấp",
        weight=76,
        tactic_vi="Đánh vào tâm lý hoảng loạn của phụ huynh để ép chuyển tiền ngay",
        keywords=("cấp cứu", "tai nạn", "chấn thương sọ não", "phòng mổ", "chuyển tiền mổ gấp", "bác sĩ gọi", "thầy giáo gọi", "đang ở bệnh viện", "chuyển gấp"),
        min_hits=2,
        advice_vi="Bình tĩnh cúp máy và gọi ngay số điện thoại giáo viên chủ nhiệm, văn phòng nhà trường hoặc người thân để kiểm chứng!",
    ),
)

CALL_DEMO_SCRIPTS: dict[str, dict[str, str]] = {
    "police_call": {
        "title": "Mẫu 1: Giả Công an báo liên quan đường dây rửa tiền",
        "transcript": (
            "Alo, tôi là cán bộ Cục Cảnh sát điều tra. Số CCCD của anh đang dính tới vụ án rửa tiền và ma túy. "
            "Chúng tôi đã có lệnh bắt tạm giam. Để chứng minh trong sạch, anh phải giữ bí mật điều tra, không được nói với ai "
            "và chuyển tiền vào tài khoản tạm giữ của cơ quan để xác minh ngay trong 30 phút."
        ),
    },
    "evn_call": {
        "title": "Mẫu 2: Giả Điện lực EVN dọa cắt điện sau 2 giờ",
        "transcript": (
            "Chào anh chị, tôi gọi từ tổng đài Điện lực EVN. Gia đình mình còn nợ tiền điện tháng trước, "
            "hệ thống sẽ cắt điện trong vòng 2 giờ nữa. Anh chị kết bạn Zalo với em để em gửi link cài app điện lực thanh toán gấp nhé."
        ),
    },
    "clean_family_call": {
        "title": "Mẫu 3: Cuộc gọi bình thường của người thân (Đối chứng sạch)",
        "transcript": (
            "Alo mẹ ơi, chiều nay con tan học lúc 5 giờ rồi con ghé chợ mua rau với trái cây về nấu cơm tối nhé. "
            "Mẹ ở nhà nghỉ ngơi đi ạ."
        ),
    },
}


class _GeminiCallTranscriptSchema(BaseModel):
    transcript_vi: str = ""
    scam_likelihood_0_100: int = 0
    summary_vi: str = ""


async def analyze_call_audio_or_transcript(
    *,
    transcript: str = "",
    audio_bytes: bytes | None = None,
    audio_mime: str = "audio/mpeg",
) -> dict[str, Any]:
    """Phân tích tệp ghi âm (nếu có Gemini API key) hoặc nội dung cuộc gọi tiếng Việt."""
    combined = (transcript or "").strip()
    engine_mode = "local_call_scam_8_rules"
    audio_note = ""

    if audio_bytes:
        if len(audio_bytes) > MAX_CALL_AUDIO_BYTES:
            raise ValueError("Tệp ghi âm vượt quá giới hạn an toàn 10 MB.")
        if settings.gemini_api_key.strip():
            gem, gem_mode = await call_gemini_json(
                task="xai",
                system_instruction=(
                    "Bạn là chuyên gia phòng chống lừa đảo qua điện thoại tại Việt Nam (Lá Chắn Số). "
                    "Hãy chép lại nguyên văn nội dung cuộc gọi bằng tiếng Việt có dấu (transcript_vi) "
                    "và tóm tắt ngắn gọn dấu hiệu lừa đảo (summary_vi)."
                ),
                user_text="Hãy phiên âm đoạn ghi âm cuộc gọi tiếng Việt này và đánh giá rủi ro lừa đảo.",
                response_schema=_GeminiCallTranscriptSchema,
                image_bytes=audio_bytes,
                image_mime=audio_mime or "audio/mpeg",
                timeout_s=25.0,
            )
            if gem and gem_mode:
                engine_mode = f"{gem_mode}+local_call_rules"
                t_vi = str(gem.get("transcript_vi") or "").strip()
                if t_vi:
                    combined = f"{combined}\n{t_vi}".strip()
            else:
                audio_note = "Không gọi được bộ phiên âm đám mây — hãy dán thêm lời thoại cuộc gọi để phân tích chi tiết."
        else:
            audio_note = (
                "Máy chủ đang ở chế độ 0đ ngoại tuyến (chưa gắn GEMINI_API_KEY phiên âm âm thanh). "
                "Bạn hãy dán tóm tắt lời thoại cuộc gọi vào ô văn bản để quét tức thì 8 kịch bản lừa đảo!"
            )

    lower = combined.lower()
    matches: list[dict[str, Any]] = []
    score = 0
    for rule in CALL_SCAM_RULES:
        hits = [kw for kw in rule.keywords if kw in lower]
        if len(hits) >= rule.min_hits:
            score = max(score, rule.weight) + (10 if score > 0 else 0)
            matches.append(
                {
                    "scenario_id": rule.id,
                    "title_vi": rule.title_vi,
                    "tactic_vi": rule.tactic_vi,
                    "matched_phrases": hits[:6],
                    "advice_vi": rule.advice_vi,
                }
            )

    # Bổ sung tín hiệu áp lực tâm lý đặc trưng cuộc gọi lừa đảo
    pressure_hits = [
        p
        for p in ("không được nói với ai", "giữ bí mật", "đừng cúp máy", "trong vòng 15 phút", "trong vòng 30 phút", "chuyển khoản ngay", "đọc mã otp")
        if p in lower
    ]
    if pressure_hits and matches:
        score += 12
    elif len(pressure_hits) >= 2:
        score += 48

    score = max(0, min(100, score))
    if score >= 61:
        verdict, label = "dangerous", "Nguy hiểm cao — Cuộc gọi Lừa đảo!"
        summary = f"Phát hiện {len(matches)} kịch bản gọi điện lừa đảo điển hình tại Việt Nam: {matches[0]['title_vi']}." if matches else "Cuộc gọi có dấu hiệu gây áp lực khẩn cấp & đòi chuyển tiền/OTP cực kỳ nguy hiểm!"
        rec = matches[0]["advice_vi"] if matches else "Cúp máy ngay lập tức, tuyệt đối không chuyển tiền và không đọc mã OTP!"
    elif score >= 26:
        verdict, label = "suspicious", "Cần cảnh giác"
        summary = "Cuộc gọi có một số cụm từ tạo áp lực bất thường. Hãy xác minh lại bằng cách gọi số chính thức."
        rec = "Cúp máy và gọi lại trực tiếp cho người thân hoặc tổng đài chính thức để kiểm chứng."
    else:
        verdict, label = "safe", "Chưa thấy dấu hiệu lừa đảo"
        summary = audio_note or "Nội dung cuộc gọi chưa xuất hiện kịch bản đe dọa, giả danh cơ quan hay đòi OTP/tiền gấp."
        rec = "Luôn giữ nguyên tắc 3 KHÔNG: Không đọc OTP, Không cài tệp .apk từ người lạ, Không chuyển tiền khi chưa xác minh."

    return {
        "risk_score": score,
        "verdict": verdict,
        "verdict_label": label,
        "engine_mode": engine_mode,
        "transcript": combined[:2000],
        "matched_scenarios": matches,
        "pressure_signals": pressure_hits,
        "summary_vi": summary,
        "recommendation_vi": rec,
        "speech_text_vi": f"{label}. {summary} {rec}",
    }
