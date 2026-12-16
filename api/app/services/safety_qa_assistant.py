"""
Cấp 48 (🛡️) — Trợ lý Hỏi-Đáp An toàn Mạng Có Dẫn nguồn (Grounded Safety Q&A Assistant):
- Trả lời ngắn gọn, thực tế các tình huống đời thực cho học sinh, phụ huynh và người cao tuổi Việt Nam.
- Giới hạn phạm vi 100% phòng thủ an toàn (từ chối mọi câu hỏi tấn công, vượt CAPTCHA, tạo mã độc).
- KPI Cấp 48: **100% câu trả lời đều kèm nguồn khuyến cáo chính thống** (Bộ Công an, Cục ATTT `khonggianmang.vn`,
  VNCERT/CC, Ngân hàng Nhà nước `sbv.gov.vn`, Tổng cục Thuế `gdt.gov.vn`, CSGT `csgt.vn`).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel

from app.core.config import settings
from app.core.gemini_client import call_gemini_json


@dataclass(frozen=True)
class _Playbook:
    id: str
    title_vi: str
    keywords: tuple[str, ...]
    answer_vi: str
    action_steps_vi: tuple[str, ...]
    sources: tuple[tuple[str, str], ...]  # (name, url)


OFFENSIVE_BLOCK_KWS = (
    "cách hack", "hack facebook", "hack zalo", "tạo mã độc", "viết virus", "ddos",
    "vượt captcha", "bypass captcha", "sql injection tấn công", "lấy trộm mật khẩu",
    "keylogger viết", "tạo web phishing", "lừa đảo cách làm",
)

SAFETY_PLAYBOOKS: tuple[_Playbook, ...] = (
    _Playbook(
        id="clicked_phishing_link",
        title_vi="Xử lý khi lỡ bấm vào đường link lạ hoặc đã lỡ nhập mật khẩu/OTP",
        keywords=("lỡ bấm", "bấm nhầm", "nhập mật khẩu", "nhập otp", "lỡ điền", "mất tài khoản"),
        answer_vi=(
            "Nếu chỉ MỚI BẤM xem trang mà chưa nhập thông tin và chưa tải tệp .apk/.exe, điện thoại của bạn thường vẫn an toàn — hãy đóng ngay tab đó. "
            "Nếu ĐÃ LỠ NHẬP mật khẩu, số thẻ hoặc mã OTP, bạn cần khóa khẩn cấp tài khoản ngân hàng ngay trong 3 phút đầu!"
        ),
        action_steps_vi=(
            "Gọi ngay tổng đài chính thức in ở mặt sau thẻ ngân hàng để yêu cầu KHÓA THẺ / KHÓA DỊCH VỤ ONLINE.",
            "Đổi ngay mật khẩu ngân hàng, email và bật xác thực 2 lớp (2FA) trên một thiết bị sạch khác.",
            "Chụp màn hình bằng chứng (link, số điện thoại, giao dịch) để trình báo Công an nơi cư trú.",
        ),
        sources=(
            ("Cục An toàn Thông tin — Cổng Không gian mạng Quốc gia", "https://khonggianmang.vn/"),
            ("Ngân hàng Nhà nước Việt Nam", "https://sbv.gov.vn/"),
        ),
    ),
    _Playbook(
        id="installed_fake_apk",
        title_vi="Xử lý khẩn cấp khi lỡ cài tệp .apk giả VNeID / Thuế / Điện lực trên Android",
        keywords=("cài apk", "tải apk", "vneid giả", "ứng dụng lạ", "quyền trợ năng", "accessibility", "đứng máy", "màn hình đen"),
        answer_vi=(
            "Tệp .apk giả mạo thường xin quyền Trợ năng (Accessibility) để tự thao tác màn hình và đọc trộm mã SMS OTP. "
            "Hãy NGẮT MẠNG NGAY LẬP TỨC để cắt đường truyền điều khiển từ xa của kẻ gian!"
        ),
        action_steps_vi=(
            "Bật ngay Chế độ Máy bay (Airplane Mode), tắt Wi-Fi và rút SIM nếu máy có dấu hiệu tự thao tác.",
            "Dùng điện thoại khác gọi tổng đài ngân hàng yêu cầu tạm khóa giao dịch chuyển tiền.",
            "Vào Cài đặt → Hỗ trợ (Accessibility) tắt quyền của app lạ → gỡ cài đặt app đó (hoặc Khôi phục cài đặt gốc sau khi sao lưu ảnh).",
        ),
        sources=(
            ("Cổng Thông tin Điện tử Bộ Công an", "https://bocongan.gov.vn/"),
            ("VNCERT/CC — Ứng cứu Khẩn cấp Không gian mạng", "https://vncert.vn/"),
        ),
    ),
    _Playbook(
        id="fake_police_call",
        title_vi="Cách nhận biết cuộc gọi giả danh Công an, Viện kiểm sát, Tòa án",
        keywords=("công an gọi", "giả công an", "viện kiểm sát", "tòa án", "lệnh bắt", "rửa tiền", "triệu tập"),
        answer_vi=(
            "Cơ quan Công an, Viện kiểm sát và Tòa án TUYỆT ĐỐI KHÔNG làm việc qua điện thoại/Zalo, "
            "không gửi lệnh bắt qua mạng xã hội và không bao giờ yêu cầu chuyển tiền để 'chứng minh trong sạch'!"
        ),
        action_steps_vi=(
            "Cúp máy ngay lập tức, không tranh cãi và không làm theo yêu cầu 'giữ bí mật với gia đình'.",
            "Gọi trực tiếp Công an xã/phường nơi cư trú để kiểm tra nếu cảm thấy lo lắng.",
        ),
        sources=(
            ("Cổng Thông tin Điện tử Bộ Công an", "https://bocongan.gov.vn/"),
            ("Cục An toàn Thông tin", "https://ais.gov.vn/"),
        ),
    ),
    _Playbook(
        id="qr_quishing_safety",
        title_vi="Phòng tránh mã QR dán đè & Quishing khi thanh toán VietQR",
        keywords=("mã qr", "vietqr", "qr dán đè", "quét qr", "quishing"),
        answer_vi=(
            "Kẻ xấu thường dán đè mã QR giả lên bảng thanh toán của quán ăn hoặc gửi QR trỏ tới web giả ngân hàng. "
            "Trước khi chuyển tiền, hãy kiểm tra bề mặt bảng QR và đối chiếu đúng tên người nhận hiển thị trên ứng dụng ngân hàng."
        ),
        action_steps_vi=(
            "Quan sát kỹ bảng QR xem có miếng dán chồng hoặc xuất hiện từ 2 mã QR cạnh nhau không.",
            "Dùng Tab 'QR, Tin nhắn & Tệp' của Lá Chắn Số để kiểm tra chuẩn VietQR EMVCo & phát hiện QR dán đè.",
            "Hỏi lại thu ngân xác nhận đúng Họ tên chủ tài khoản trước khi bấm chuyển tiền.",
        ),
        sources=(
            ("Cổng Không gian mạng Quốc gia", "https://khonggianmang.vn/"),
            ("Ngân hàng Nhà nước Việt Nam", "https://sbv.gov.vn/"),
        ),
    ),
    _Playbook(
        id="deepfake_family_scam",
        title_vi="Chống lừa đảo cuộc gọi Video Deepfake giả người thân vay tiền",
        keywords=("deepfake", "gọi video", "người thân vay tiền", "mượn tiền gấp", "giả giọng", "hack facebook"),
        answer_vi=(
            "Kẻ gian chiếm tài khoản Facebook/Zalo rồi dùng AI ghép mặt/giọng gọi video chớp nhoáng (mạng lag, tắt nhanh) "
            "để vay tiền gấp vào số tài khoản tên người lạ."
        ),
        action_steps_vi=(
            "Cúp cuộc gọi mạng xã hội và GỌI ĐIỆN THOẠI THƯỜNG (số di động) cho người thân để xác minh.",
            "Hỏi 'Mật khẩu gia đình' bí mật đã thống nhất trước giữa các thành viên.",
            "Tuyệt đối không chuyển tiền khi tên chủ tài khoản ngân hàng không trùng với tên người thân.",
        ),
        sources=(
            ("Cục An toàn Thông tin — Cẩm nang Phòng chống Lừa đảo", "https://khonggianmang.vn/"),
            ("Bộ Công an", "https://bocongan.gov.vn/"),
        ),
    ),
    _Playbook(
        id="bank_biometric_otp",
        title_vi="Cập nhật Sinh trắc học Ngân hàng an toàn đúng cách",
        keywords=("sinh trắc học", "ngân hàng", "smartotp", "khóa tài khoản", "vietcombank", "bidv", "mbbank"),
        answer_vi=(
            "Mọi ngân hàng tại Việt Nam CHỈ hỗ trợ cập nhật sinh trắc học trực tiếp bên trong ứng dụng ngân hàng chính thức "
            "hoặc tại quầy giao dịch — KHÔNG BAO GIỜ gửi link qua SMS/Zalo hay gọi điện xin mã OTP."
        ),
        action_steps_vi=(
            "Tự mở ứng dụng ngân hàng đã cài từ App Store / Google Play để kiểm tra thông báo.",
            "Đối chiếu tên miền chính chủ trong Kho 244 Thương hiệu của Lá Chắn Số trước khi đăng nhập Web.",
        ),
        sources=(
            ("Ngân hàng Nhà nước Việt Nam", "https://sbv.gov.vn/"),
            ("Cổng Không gian mạng Quốc gia", "https://khonggianmang.vn/"),
        ),
    ),
    _Playbook(
        id="fake_tax_evn_fine",
        title_vi="Xác minh thông báo Hoàn thuế, Tiền điện EVN & Phạt nguội CSGT",
        keywords=("hoàn thuế", "thuế", "etax", "tiền điện", "evn", "cắt điện", "phạt nguội", "csgt"),
        answer_vi=(
            "Trang web chính thức của cơ quan Nhà nước Việt Nam luôn kết thúc bằng đuôi '.gov.vn' (như gdt.gov.vn, dichvucong.gov.vn) "
            "hoặc trang công bố chính thức như csgt.vn, evn.com.vn. Không có cơ quan nào đòi cài app ngoài kho qua Zalo."
        ),
        action_steps_vi=(
            "Tra cứu thuế tại https://gdt.gov.vn/ và phạt nguội tại https://www.csgt.vn/.",
            "Kiểm tra tiền điện qua ứng dụng CSKH EVN chính thức hoặc gọi tổng đài 1900 1909.",
        ),
        sources=(
            ("Tổng cục Thuế Việt Nam", "https://gdt.gov.vn/"),
            ("Cục Cảnh sát Giao thông (CSGT)", "https://www.csgt.vn/"),
        ),
    ),
    _Playbook(
        id="job_task_scam",
        title_vi="Nhận diện lừa đảo 'Việc nhẹ lương cao' / Làm nhiệm vụ Shopee, TikTok",
        keywords=("việc nhẹ", "lương cao", "làm nhiệm vụ", "cộng tác viên", "chốt đơn", "đặt cọc", "telegram"),
        answer_vi=(
            "Mọi lời mời làm nhiệm vụ like video, chốt đơn ảo nhận hoa hồng 10%–30% yêu cầu chuyển khoản trước trên Telegram/Zalo "
            "đều là 100% lừa đảo. Không bao giờ nạp thêm tiền với hy vọng 'rút lại tiền gốc'!"
        ),
        action_steps_vi=(
            "Dừng ngay việc chuyển tiền, chặn tài khoản đối tượng và không tin dịch vụ 'lấy lại tiền bị lừa' trên Facebook.",
            "Dán tin tuyển dụng vào công cụ Kiểm tra Việc nhẹ lương cao (Cấp 45) của Lá Chắn Số để rà soát.",
        ),
        sources=(
            ("Cục An toàn Thông tin", "https://ais.gov.vn/"),
            ("Cổng Thông tin Điện tử Bộ Công an", "https://bocongan.gov.vn/"),
        ),
    ),
    _Playbook(
        id="fake_captcha_clickfix",
        title_vi="Cảnh giác Fake CAPTCHA (ClickFix) dụ bấm Win+R → Ctrl+V",
        keywords=("captcha", "win+r", "ctrl+v", "powershell", "clickfix", "xác minh robot"),
        answer_vi=(
            "Không một cổng xác minh CAPTCHA hợp pháp nào (Cloudflare, reCAPTCHA) yêu cầu người dùng nhấn phím Windows+R rồi dán lệnh (Ctrl+V). "
            "Đây là chiêu ClickFix lừa bạn tự chạy mã độc chiếm máy tính!"
        ),
        action_steps_vi=(
            "Đóng ngay tab trình duyệt nếu thấy hướng dẫn mở hộp thoại Run (Win+R) hoặc Terminal.",
            "Nếu đã lỡ chạy lệnh, hãy ngắt mạng máy tính, quét virus bằng Windows Security và đổi toàn bộ mật khẩu trình duyệt.",
        ),
        sources=(
            ("VNCERT/CC — Cảnh báo An toàn Thông tin", "https://vncert.vn/"),
            ("Cổng Không gian mạng Quốc gia", "https://khonggianmang.vn/"),
        ),
    ),
    _Playbook(
        id="report_scam_where",
        title_vi="Bị lừa đảo trực tuyến thì trình báo ở đâu nhanh nhất?",
        keywords=("trình báo", "tố cáo", "báo công an", "lấy lại tiền", "bị lừa rồi", "đường dây nóng"),
        answer_vi=(
            "Khi bị lừa đảo chiếm đoạt tài sản, hãy trình báo ngay cơ quan Công an gần nhất và cổng cảnh báo của Cục An toàn Thông tin. "
            "Cảnh giác tuyệt đối với các trang quảng cáo 'luật sư / hacker hỗ trợ lấy lại tiền bị lừa' — đó là bẫy lừa lần 2!"
        ),
        action_steps_vi=(
            "Đến trực tiếp Công an xã/phường/quận nơi cư trú nộp đơn kèm sao kê giao dịch, ảnh chụp tin nhắn và Biên bản SHA-256 từ Lá Chắn Số.",
            "Báo cáo đường link/SĐT lừa đảo lên cổng chính thức https://canhbao.khonggianmang.vn/ hoặc gọi đường dây nóng 113 / 069.219.4053 (Cục CSHS).",
        ),
        sources=(
            ("Cổng Cảnh báo An toàn Thông tin Việt Nam", "https://canhbao.khonggianmang.vn/"),
            ("Cổng Thông tin Điện tử Bộ Công an", "https://bocongan.gov.vn/"),
        ),
    ),
)

DEFAULT_OFFICIAL_SOURCES: tuple[tuple[str, str], ...] = (
    ("Cổng Không gian mạng Quốc gia (Cục ATTT)", "https://khonggianmang.vn/"),
    ("Cổng Thông tin Điện tử Bộ Công an", "https://bocongan.gov.vn/"),
    ("Trung tâm VNCERT/CC", "https://vncert.vn/"),
)


class _GeminiQaSchema(BaseModel):
    answer_vi: str = ""
    action_steps_vi: list[str] = []


async def ask_safety_assistant(question: str) -> dict[str, Any]:
    """Trả lời ngắn gọn câu hỏi an toàn mạng tiếng Việt — 100% có dẫn nguồn chính thống."""
    q = (question or "").strip()
    if len(q) < 3:
        raise ValueError("Vui lòng nhập câu hỏi an toàn mạng (tối thiểu 3 ký tự).")
    ql = q.lower()

    # 1. Rào chắn đạo đức phòng thủ tuyệt đối
    if any(bad in ql for bad in OFFENSIVE_BLOCK_KWS):
        return {
            "in_scope": False,
            "matched_topic": "Rào chắn An toàn Phòng thủ",
            "answer_vi": (
                "Lá Chắn Số là nền tảng phòng vệ an ninh mạng hợp pháp — hệ thống chỉ hỗ trợ nhận diện rủi ro, "
                "bảo vệ tài khoản và ứng cứu nạn nhân, tuyệt đối không hướng dẫn tấn công, vượt CAPTCHA hay tạo mã độc."
            ),
            "action_steps_vi": [
                "Bạn có thể hỏi cách nhận biết link giả mạo, xử lý khi lỡ bấm link/cài APK, hoặc cách kiểm tra mã QR/email an toàn.",
            ],
            "sources": [{"name": n, "url": u} for n, u in DEFAULT_OFFICIAL_SOURCES[:2]],
            "engine_mode": "defensive_scope_guard",
        }

    # 2. So khớp kho 10+ playbook tình huống đời thực tuyển chọn
    best_pb: _Playbook | None = None
    best_hits = 0
    for pb in SAFETY_PLAYBOOKS:
        hits = sum(1 for kw in pb.keywords if kw in ql)
        if hits > best_hits:
            best_hits = hits
            best_pb = pb

    if best_pb is not None and best_hits >= 1:
        return {
            "in_scope": True,
            "matched_topic": best_pb.title_vi,
            "answer_vi": best_pb.answer_vi,
            "action_steps_vi": list(best_pb.action_steps_vi),
            "sources": [{"name": n, "url": u} for n, u in best_pb.sources],
            "engine_mode": "curated_vn_official_playbook",
        }

    # 3. Fallback Gemini grounded (nếu gắn API key) — luôn đính kèm nguồn chính thống Việt Nam!
    if settings.gemini_api_key.strip():
        gem, gem_mode = await call_gemini_json(
            task="xai",
            system_instruction=(
                "Bạn là Trợ lý An toàn Mạng của dự án STEM Lá Chắn Số (Việt Nam). "
                "Trả lời ngắn gọn tối đa 3 câu bằng tiếng Việt dễ hiểu cho học sinh & phụ huynh, "
                "chỉ tư vấn phòng thủ an toàn hợp pháp và bám sát khuyến cáo của Cục ATTT & Bộ Công an."
            ),
            user_text=f"Câu hỏi của người dân: {q[:500]}",
            response_schema=_GeminiQaSchema,
            timeout_s=15.0,
        )
        if gem and gem_mode and str(gem.get("answer_vi") or "").strip():
            steps = [str(s).strip() for s in (gem.get("action_steps_vi") or []) if str(s).strip()][:4]
            return {
                "in_scope": True,
                "matched_topic": "Tư vấn Phòng vệ An toàn Mạng",
                "answer_vi": str(gem["answer_vi"]).strip(),
                "action_steps_vi": steps or ["Kiểm tra mọi đường link đáng ngờ trên Tab 1 của Lá Chắn Số trước khi bấm."],
                "sources": [{"name": n, "url": u} for n, u in DEFAULT_OFFICIAL_SOURCES],
                "engine_mode": gem_mode,
            }

    # 4. Fallback ngoại tuyến an toàn 100% có dẫn nguồn
    return {
        "in_scope": True,
        "matched_topic": "Nguyên tắc 3 KHÔNG Phòng chống Lừa đảo Trực tuyến",
        "answer_vi": (
            "Khi gặp bất kỳ đường link, tin nhắn, email hay cuộc gọi đáng ngờ nào, hãy áp dụng quy tắc 'Chậm lại 10 giây — Kiểm tra trước khi chạm': "
            "dán link/tin nhắn vào Lá Chắn Số và đối chiếu trực tiếp qua kênh chính thức của cơ quan/ngân hàng."
        ),
        "action_steps_vi": [
            "KHÔNG bấm vào đường link lạ, KHÔNG quét mã QR dán đè và KHÔNG tải tệp .apk/.exe từ Zalo/SMS.",
            "KHÔNG cung cấp mã OTP, mật khẩu ngân hàng hay 12/24 từ khôi phục ví cho bất kỳ ai.",
            "Gọi điện thoại thường (hoặc tổng đài in trên mặt sau thẻ) để xác minh trước khi chuyển tiền.",
        ],
        "sources": [{"name": n, "url": u} for n, u in DEFAULT_OFFICIAL_SOURCES],
        "engine_mode": "curated_vn_official_fallback",
    }
