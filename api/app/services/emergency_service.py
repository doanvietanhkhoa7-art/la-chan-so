"""
Cấp 51–54 (⭐ LÕI THI & 🛡️) — Trung tâm Ứng cứu Khẩn cấp 30 Giây, 42 Tổng đài Khóa thẻ, Gỡ Spyware Android & Mật khẩu Gia đình:
- Cấp 51: Nút Khẩn cấp "Tôi Lỡ Bấm Vào Link / Cài APK Rồi!" — 3 câu hỏi phân loại → checklist cứu tài khoản từng phút (< 30 giây).
- Cấp 52: Danh bạ 1 Chạm Tổng đài Khóa thẻ 40+ Ngân hàng & Ví điện tử VN (100% có nguồn chính thức & ngày kiểm tra).
- Cấp 53: Hướng dẫn trực quan từng bước gỡ ứng dụng gián điệp & tắt quyền Trợ năng (Accessibility Service) trên Android (< 5 phút).
- Cấp 54: Bộ "Mật khẩu Gia đình" chống lừa đảo Video Call / Giọng nói Deepfake giả người thân (mẫu in 1 trang A4).
"""

from __future__ import annotations

import json
import secrets
from typing import Any

from app.core.config import settings

FAMILY_PASSPHRASE_BANK: tuple[tuple[str, str], ...] = (
    ("Con mèo mướp ăn cá rán", "Câu hỏi gợi nhớ: 'Nhà mình nuôi con gì thích ăn gì?'"),
    ("Bánh chưng xanh ngày Tết ngoại", "Câu hỏi gợi nhớ: 'Món tủ nhà mình mỗi dịp Tết?'"),
    ("Hoa phượng đỏ sân trường cấp ba", "Câu hỏi gợi nhớ: 'Cây gì nở đỏ rực trước cổng trường?'"),
    ("Cà phê sữa đá không đường", "Câu hỏi gợi nhớ: 'Đồ uống buổi sáng đặc biệt của ba/mẹ?'"),
    ("Biển Đà Nẵng mùa hè năm ngoái", "Câu hỏi gợi nhớ: 'Chuyến đi biển nhớ nhất của cả nhà?'"),
    ("Bún bò Huế cay vừa thôi", "Câu hỏi gợi nhớ: 'Món bún cả nhà hay ăn sáng Chủ nhật?'"),
    ("Chiếc xe đạp màu xanh dương", "Câu hỏi gợi nhớ: 'Màu chiếc xe đạp đầu tiên của con?'"),
    ("Quả xoài cát Hòa Lộc chín vàng", "Câu hỏi gợi nhớ: 'Loại quả yêu thích của ông bà?'"),
)


def list_bank_hotlines(*, q: str = "", item_type: str = "") -> dict[str, Any]:
    """Cấp 52: Trả danh bạ 40+ tổng đài khóa thẻ Ngân hàng & Ví điện tử có nguồn xác thực 100%."""
    path = settings.data_dir / "vn_bank_hotlines.json"
    if not path.exists():
        return {"verified_date": "", "total": 0, "hotlines": []}
    raw = json.loads(path.read_text(encoding="utf-8"))
    items = list(raw.get("hotlines", []))
    ql = (q or "").strip().lower()
    tl = (item_type or "").strip().lower()
    if tl:
        items = [x for x in items if str(x.get("type", "")).lower() == tl]
    if ql:
        items = [
            x
            for x in items
            if ql in str(x.get("name", "")).lower()
            or ql in str(x.get("id", "")).lower()
            or ql in str(x.get("hotline", "")).lower()
        ]
    return {
        "verified_date": str(raw.get("verified_date") or ""),
        "note_vi": str(raw.get("note_vi") or ""),
        "total": len(items),
        "hotlines": items,
    }


def triage_emergency(
    *,
    incident_type: str,
    shared_sensitive: str = "unsure",
    bank_query: str = "",
) -> dict[str, Any]:
    """
    Cấp 51: Phân loại sự cố từ 3 câu hỏi → Checklist ứng cứu từng phút (< 30 giây):
    - incident_type: 'clicked_only' | 'entered_creds_otp' | 'installed_apk' | 'transferred_money'
    - shared_sensitive: 'none' | 'password_otp' | 'cccd_card' | 'unsure'
    """
    inc = (incident_type or "clicked_only").strip().lower()
    sens = (shared_sensitive or "unsure").strip().lower()
    matched_hotlines = list_bank_hotlines(q=bank_query)["hotlines"][:3] if bank_query.strip() else []

    if inc == "installed_apk":
        urgency = "critical"
        headline = "KHẨN CẤP CẤP ĐỘ ĐỎ — LỠ CÀI TỆP .APK ĐỘC HẠI!"
        steps = [
            {"minute": "Phút 0–1 (NGAY LẬP TỨC)", "title_vi": "Cắt đứt mọi kết nối mạng của điện thoại", "detail_vi": "Bật CHẾ ĐỘ MÁY BAY (Airplane Mode), tắt Wi-Fi và rút khay SIM ngay để cắt điều khiển từ xa và chặn kẻ gian đọc SMS OTP."},
            {"minute": "Phút 1–3", "title_vi": "Dùng ĐIỆN THOẠI KHÁC gọi khóa ngân hàng", "detail_vi": "Gọi ngay tổng đài chính thức ngân hàng/ví của bạn (bên dưới) báo 'Nghi bị cài mã độc Android, yêu cầu tạm khóa giao dịch online & khóa thẻ'."},
            {"minute": "Phút 3–5", "title_vi": "Tắt quyền Trợ năng (Accessibility) & Gỡ app giả", "detail_vi": "Vào Cài đặt → Hỗ trợ (Accessibility) → tắt quyền của app lạ → vào Ứng dụng gỡ bỏ tệp .apk vừa cài. Nếu máy tự bấm/không gỡ được, hãy khởi động chế độ An toàn (Safe Mode) hoặc sao lưu ảnh rồi Khôi phục cài đặt gốc."},
            {"minute": "Phút 5–15", "title_vi": "Đổi mật khẩu trên thiết bị sạch & Trình báo", "detail_vi": "Đổi mật khẩu ngân hàng, email, Zalo trên máy khác; giữ lại tin nhắn/số điện thoại để trình báo Công an nếu có thiệt hại."},
        ]
    elif inc == "transferred_money":
        urgency = "critical"
        headline = "KHẨN CẤP — ĐÃ CHUYỂN TIỀN CHO ĐỐI TƯỢNG LỪA ĐẢO!"
        steps = [
            {"minute": "Phút 0–2", "title_vi": "Dừng ngay mọi giao dịch tiếp theo", "detail_vi": "TUYỆT ĐỐI KHÔNG chuyển thêm tiền với lời hứa 'nộp thêm để rút lại tiền gốc' — đó là bẫy lừa vét sạch!"},
            {"minute": "Phút 2–5", "title_vi": "Gọi ngay ngân hàng của bạn để ghi nhận khiếu nại giao dịch", "detail_vi": "Cung cấp mã giao dịch, giờ chuyển, số tài khoản nhận để ngân hàng hỗ trợ tra soát/cảnh báo khẩn cấp."},
            {"minute": "Phút 5–15", "title_vi": "Thu thập đủ bằng chứng không chỉnh sửa", "detail_vi": "Chụp ảnh sao kê giao dịch, lịch sử chat Zalo/Telegram, số điện thoại gọi đến và đường link lừa đảo (dùng Lá Chắn Số xuất Biên bản SHA-256)."},
            {"minute": "Trong 1 giờ đầu", "title_vi": "Trình báo trực tiếp Công an xã/phường gần nhất", "detail_vi": "Nộp đơn trình báo tại Công an địa phương hoặc gọi đường dây nóng Cục CSHS 069.219.4053. Cảnh giác tuyệt đối với quảng cáo 'lấy lại tiền bị lừa' trên Facebook!"},
        ]
    elif inc == "entered_creds_otp" or sens in ("password_otp", "cccd_card"):
        urgency = "high"
        headline = "KHẨN CẤP — ĐÃ LỠ NHẬP MẬT KHẨU / MÃ OTP / THÔNG TIN THẺ!"
        steps = [
            {"minute": "Phút 0–2", "title_vi": "Khóa thẻ & dịch vụ ngân hàng điện tử ngay", "detail_vi": "Mở app ngân hàng chính thức chọn 'Khóa thẻ tạm thời' hoặc bấm gọi ngay tổng đài 24/7 bên dưới."},
            {"minute": "Phút 2–5", "title_vi": "Đổi mật khẩu tài khoản bị lộ & mọi tài khoản dùng chung mật khẩu", "detail_vi": "Đặt mật khẩu mới dài ≥ 12 ký tự, không trùng lặp và bật xác thực 2 lớp (2FA)."},
            {"minute": "Phút 5–10", "title_vi": "Kiểm tra biến động số dư & thiết bị lạ đăng nhập", "detail_vi": "Kiểm tra mục 'Quản lý thiết bị đăng nhập' trong app Ngân hàng/Zalo/Facebook/Gmail và đăng xuất toàn bộ thiết bị lạ."},
            {"minute": "Phút 10–15", "title_vi": "Lưu bằng chứng & cảnh báo người thân", "detail_vi": "Chụp lại đường link/tin nhắn lừa đảo để báo cáo lên Lá Chắn Số và canhbao.khonggianmang.vn."},
        ]
    else:
        urgency = "low"
        headline = "BÌNH TĨNH — MỚI CHỈ BẤM XEM LINK (CHƯA NHẬP GÌ, CHƯA CÀI FILE)"
        steps = [
            {"minute": "Phút 0–1", "title_vi": "Đóng ngay tab trình duyệt chứa đường link lạ", "detail_vi": "Chỉ mở xem trang web trên trình duyệt cập nhật mà chưa nhập mật khẩu/OTP và chưa tải/cài tệp .apk/.exe thì thiết bị của bạn thường vẫn an toàn!"},
            {"minute": "Phút 1–3", "title_vi": "Kiểm tra thư mục Tệp đã tải xuống (Downloads)", "detail_vi": "Nếu thấy có tệp lạ (.apk, .zip, .exe) tự tải về, hãy XÓA NGAY mà không bấm mở."},
            {"minute": "Phút 3–5", "title_vi": "Xóa dữ liệu trang web & chặn số/tài khoản gửi link", "detail_vi": "Nếu trang hỏi quyền Thông báo (Allow Notifications), hãy vào Cài đặt trình duyệt → Quyền trang web → Thu hồi thông báo rác."},
        ]

    return {
        "incident_type": inc,
        "shared_sensitive": sens,
        "urgency": urgency,
        "headline_vi": headline,
        "estimated_response_seconds": 15,
        "steps": steps,
        "recommended_hotlines": matched_hotlines or list_bank_hotlines()["hotlines"][:6],
        "android_guide_included": inc == "installed_apk",
    }


def get_android_spyware_removal_guide() -> dict[str, Any]:
    """Cấp 53: Hướng dẫn trực quan từng bước tắt quyền Trợ năng (Accessibility) & gỡ App gián điệp Android (< 5 phút)."""
    return {
        "title_vi": "Hướng dẫn 6 Bước Gỡ App Gián điệp & Tắt Quyền Trợ năng (Android)",
        "estimated_minutes": 4,
        "steps": [
            {"step": 1, "icon": "✈️", "title_vi": "Bật Chế độ Máy bay & Tắt Wi-Fi", "detail_vi": "Kéo thanh trạng thái từ trên xuống → bật biểu tượng Máy bay ✈️ và tắt Wi-Fi ngay để kẻ gian không thể điều khiển từ xa hay đen màn hình."},
            {"step": 2, "icon": "🛡️", "title_vi": "Tắt quyền Trợ năng (Accessibility Service)", "detail_vi": "Vào Cài đặt (Settings) → Hỗ trợ (Accessibility) → Ứng dụng đã cài đặt → chọn ứng dụng lạ (thường giả tên VNeID, Dịch vụ công, Thuế, EVN) → gạt TẮT (Off)."},
            {"step": 3, "icon": "🔑", "title_vi": "Thu hồi quyền Quản trị Thiết bị (Device Admin)", "detail_vi": "Vào Cài đặt → Bảo mật & Quyền riêng tư → Ứng dụng quản trị thiết bị → bỏ chọn ứng dụng lạ nếu đang bật."},
            {"step": 4, "icon": "🗑️", "title_vi": "Gỡ cài đặt ứng dụng gián điệp", "detail_vi": "Vào Cài đặt → Ứng dụng (Apps) → tìm ứng dụng giả vừa cài (hoặc app không có biểu tượng/tên trống) → bấm Gỡ cài đặt (Uninstall)."},
            {"step": 5, "icon": "⚙️", "title_vi": "Nếu không gỡ được: Vào Chế độ An toàn (Safe Mode)", "detail_vi": "Nhấn giữ nút Nguồn → nhấn giữ biểu tượng 'Tắt nguồn' trên màn hình 3 giây → chọn 'Khởi động lại ở Chế độ An toàn (Safe Mode)' rồi lặp lại Bước 2–4."},
            {"step": 6, "icon": "🧹", "title_vi": "Tắt 'Cài đặt ứng dụng không rõ nguồn gốc'", "detail_vi": "Vào Cài đặt → Ứng dụng → Quyền truy cập đặc biệt → Cài đặt ứng dụng không xác định → TẮT hết đối với Chrome, Zalo và Trình quản lý tệp."},
        ],
    }


def generate_family_passphrase_card(family_name: str = "Gia đình mình") -> dict[str, Any]:
    """Cấp 54: Sinh bộ 'Mật khẩu Gia đình' chống lừa đảo Deepfake Video/Giọng nói (1 trang in được)."""
    clean_name = (family_name or "Gia đình mình").strip()[:60]
    picked = secrets.SystemRandom().sample(list(FAMILY_PASSPHRASE_BANK), 3)
    return {
        "family_name": clean_name,
        "title_vi": f"THẺ MẬT KHẨU GIA ĐÌNH CHỐNG LỪA ĐẢO DEEPFAKE — {clean_name.upper()}",
        "golden_rule_vi": (
            "QUY TẮC 2 BƯỚC: Khi nhận cuộc gọi video/nhắn tin từ người thân vay tiền gấp → "
            "(1) Cúp máy mạng xã hội, gọi lại bằng SỐ DI ĐỘNG THƯỜNG; "
            "(2) Hỏi đúng Mật khẩu Gia đình bên dưới. Sai hoặc né tránh = 100% LỪA ĐẢO!"
        ),
        "suggested_passphrases": [
            {"phrase": p, "hint_vi": h} for p, h in picked
        ],
        "verification_checklist_vi": [
            "Tuyệt đối KHÔNG chuyển tiền nếu tên chủ tài khoản ngân hàng KHÔNG TRÙNG với tên người thân.",
            "Kẻ gian dùng Deepfake thường chỉ gọi 3–5 giây rồi cúp với lý do 'mạng yếu' — hãy kiên quyết gọi điện thoại thường kiểm chứng.",
            "Không đọc mật khẩu gia đình trên mạng xã hội hay ghi vào tin nhắn công khai; chỉ viết giấy dán tủ lạnh hoặc nhắc nhau trực tiếp.",
        ],
        "emergency_numbers_vi": [
            "Cảnh sát phản ứng nhanh: 113",
            "Đường dây nóng Cục Cảnh sát Hình sự (C02): 069.219.4053",
            "Cổng cảnh báo an toàn thông tin quốc gia: canhbao.khonggianmang.vn",
        ],
    }
