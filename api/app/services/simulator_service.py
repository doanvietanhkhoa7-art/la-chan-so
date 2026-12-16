"""
Phòng tập Phản xạ An toàn số (Interactive Phishing Simulator Mini-game — Cấp 8):
- 18 tình huống thực chiến sát bối cảnh Việt Nam (12 tình huống lừa đảo tinh vi + 6 tình huống hợp pháp đối chứng)
- Chấm điểm, giải thích kỹ thuật chi tiết sau từng câu trả lời, cấp huy hiệu danh hiệu & lưu bảng xếp hạng ẩn danh!
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from app.db.database import _connect
from app.db.turso_sync import replicate_write

SIMULATOR_QUESTIONS: list[dict[str, Any]] = [
    {
        "id": "q01",
        "channel": "Tin nhắn SMS / Ngân hàng",
        "difficulty": "Dễ",
        "prompt": "Bạn nhận SMS: 'Tài khoản Vietcombank sắp bị khóa sinh trắc học trong 2h. Bấm ngay: hxxps://v1etcombank-xacthuc[.]xyz/login'",
        "artifact": "hxxps://v1etcombank-xacthuc[.]xyz/login",
        "answer": "scam",
        "explanation_vi": "LỪA ĐẢO! Chữ 'i' bị thay bằng số '1' (Homoglyph: v1etcombank) và đuôi tên miền là '.xyz' thay vì 'vietcombank.com.vn'.",
    },
    {
        "id": "q02",
        "channel": "Cổng Dịch vụ công",
        "difficulty": "Dễ",
        "prompt": "Bạn tự gõ địa chỉ tra cứu thủ tục hành chính trên trình duyệt: 'https://dichvucong.gov.vn/p/home/dvc-trang-chu.html'",
        "artifact": "https://dichvucong.gov.vn/p/home/dvc-trang-chu.html",
        "answer": "safe",
        "explanation_vi": "AN TOÀN! Tên miền gốc là 'dichvucong.gov.vn' có đuôi '.gov.vn' chỉ cấp độc quyền cho cơ quan nhà nước Việt Nam và có HTTPS.",
    },
    {
        "id": "q03",
        "channel": "Cuộc gọi & Zalo",
        "difficulty": "Trung bình",
        "prompt": "Người tự xưng cán bộ phường gọi Zalo kêu cập nhật VNeID mức 2 và gửi link tải tệp: 'hxxps://vneid.gov.vn.capnhat-m2[.]top/VNeID-v3.apk'",
        "artifact": "hxxps://vneid.gov.vn.capnhat-m2[.]top/VNeID-v3.apk",
        "answer": "scam",
        "explanation_vi": "LỪA ĐẢO CỰC NGUY HIỂM! Đây là thủ thuật Subdomain Spoofing ('vneid.gov.vn' chỉ là phần phụ, tên miền thật là 'capnhat-m2.top') kết hợp dụ cài file '.apk' chiếm quyền điện thoại!",
    },
    {
        "id": "q04",
        "channel": "Trình duyệt máy tính",
        "difficulty": "Khó",
        "prompt": "Một trang web hiện ô 'Tôi không phải là robot' rồi hướng dẫn: 'Bấm Win+R → Ctrl+V → Enter để hoàn tất xác minh CAPTCHA'.",
        "artifact": "Hướng dẫn bấm Win+R → Ctrl+V → Enter (ClickFix)",
        "answer": "scam",
        "explanation_vi": "LỪA ĐẢO FAKE CAPTCHA (CLICKFIX)! Không một hệ thống CAPTCHA thật nào (Cloudflare/Google) bắt người dùng bấm Win+R hay dán lệnh vào hộp thoại Run/PowerShell!",
    },
    {
        "id": "q05",
        "channel": "Quét mã QR công cộng",
        "difficulty": "Trung bình",
        "prompt": "Quán cà phê dán bảng thanh toán QR. Khi quét bằng Lá Chắn Số, mã là chuẩn VietQR EMVCo ('000201...A000000727...970436...') và tên chủ tài khoản trùng tên quán.",
        "artifact": "VietQR EMVCo — Ngân hàng Vietcombank (khớp tên chủ quán)",
        "answer": "safe",
        "explanation_vi": "AN TOÀN! Mã tuân thủ chuẩn thanh toán ngân hàng VietQR (không dẫn ra trang web lạ) và đã kiểm tra khớp tên chủ tài khoản nhận.",
    },
    {
        "id": "q06",
        "channel": "Zalo / Messenger",
        "difficulty": "Trung bình",
        "prompt": "Tin nhắn từ người lạ gửi ảnh Voucher: 'Shopee tri ân tặng 5.000.000đ! Nhận ngay tại hxxps://shopee-nhanqua-vip[.]click/claim'",
        "artifact": "hxxps://shopee-nhanqua-vip[.]click/claim",
        "answer": "scam",
        "explanation_vi": "LỪA ĐẢO COMBOSQUATTING! Ghép tên 'shopee' với từ dụ dỗ 'nhanqua-vip' trên đuôi miền lạ '.click'. Trang thật của Shopee chỉ là 'shopee.vn'.",
    },
    {
        "id": "q07",
        "channel": "Báo chí / Đọc tin tức",
        "difficulty": "Dễ",
        "prompt": "Thầy giáo gửi link bài viết về cuộc thi ViSEF: 'https://vnexpress.net/khoa-hoc/cuoc-thi-khoa-hoc-ky-thuat-hoc-sinh.html'",
        "artifact": "https://vnexpress.net/khoa-hoc/...",
        "answer": "safe",
        "explanation_vi": "AN TOÀN! Đúng tên miền chính chủ 'vnexpress.net' có chứng chỉ HTTPS hợp lệ và lịch sử hoạt động lâu năm.",
    },
    {
        "id": "q08",
        "channel": "Email Học bổng THPT",
        "difficulty": "Khó",
        "prompt": "Email chúc mừng học sinh trúng học bổng 50 triệu, yêu cầu nộp trước 500.000đ 'phí xác minh hồ sơ' trong 2 giờ qua đường link 'hxxps://hocbong-moet-vn[.]site/nop-phi'.",
        "artifact": "hxxps://hocbong-moet-vn[.]site/nop-phi",
        "answer": "scam",
        "explanation_vi": "LỪA ĐẢO HỌC BỔNG! Bộ GD&ĐT dùng tên miền 'moet.gov.vn', không bao giờ dùng đuôi '.site' và không thu phí chuyển khoản gấp để nhận học bổng.",
    },
    {
        "id": "q09",
        "channel": "Tin nhắn Điện lực",
        "difficulty": "Trung bình",
        "prompt": "Cuộc gọi tự xưng nhân viên EVN báo nhà bạn chưa đóng tiền điện và sẽ CẮT ĐIỆN SAU 2 GIỜ, yêu cầu kết bạn Zalo tải app thanh toán qua 'hxxps://evn-cskh-hoadon[.]top'.",
        "artifact": "hxxps://evn-cskh-hoadon[.]top",
        "answer": "scam",
        "explanation_vi": "LỪA ĐẢO GIẢ MẠO EVN! Thủ đoạn hù dọa cắt điện gấp + tên miền giả đuôi '.top'. Trang chính thức của EVN là 'evn.com.vn' hoặc qua app ngân hàng chính thống.",
    },
    {
        "id": "q10",
        "channel": "Ngân hàng trực tuyến",
        "difficulty": "Trung bình",
        "prompt": "Bạn truy cập dịch vụ ngân hàng số từ dấu trang đã lưu sẵn: 'https://vcbdigibank.vietcombank.com.vn/login'",
        "artifact": "https://vcbdigibank.vietcombank.com.vn/login",
        "answer": "safe",
        "explanation_vi": "AN TOÀN! Phần tên miền gốc (SLD + TLD) đúng là 'vietcombank.com.vn', còn 'vcbdigibank' là subdomain hợp lệ của chính Vietcombank.",
    },
    {
        "id": "q11",
        "channel": "Đường link có ký tự '@'",
        "difficulty": "Khó",
        "prompt": "Một liên kết trông như trang ngân hàng: 'hxxps://bidv.com.vn@login-baomat-vn[.]xyz/verify'",
        "artifact": "hxxps://bidv.com.vn@login-baomat-vn[.]xyz/verify",
        "answer": "scam",
        "explanation_vi": "LỪA ĐẢO NHÚNG KÝ TỰ '@' (Embedded Credentials)! Trình duyệt sẽ bỏ qua phần trước '@' ('bidv.com.vn') và đưa bạn thẳng tới máy chủ hacker 'login-baomat-vn.xyz'!",
    },
    {
        "id": "q12",
        "channel": "Thanh toán / Đánh sai chữ",
        "difficulty": "Khó",
        "prompt": "Bạn tìm trang nạp cước và thấy link quảng cáo: 'hxxps://vietell[.]com/cskh-khuyenmai' (nhìn thoáng qua giống 'viettel').",
        "artifact": "hxxps://vietell[.]com/cskh-khuyenmai",
        "answer": "scam",
        "explanation_vi": "LỪA ĐẢO TYPOSQUATTING! Kẻ gian đổi 'viettel' (2 chữ t, 1 chữ l) thành 'vietell' (1 chữ t, 2 chữ l) để đánh lừa mắt đọc lướt!",
    },
    {
        "id": "q13",
        "channel": "Trường Đại học / Tra cứu điểm",
        "difficulty": "Dễ",
        "prompt": "Đường link tuyển sinh chính thức của Đại học Bách khoa Hà Nội: 'https://hust.edu.vn/vi/tuyen-sinh/'",
        "artifact": "https://hust.edu.vn/vi/tuyen-sinh/",
        "answer": "safe",
        "explanation_vi": "AN TOÀN! Tên miền '.edu.vn' được VNNIC xác thực dành riêng cho cơ sở giáo dục hợp pháp tại Việt Nam.",
    },
    {
        "id": "q14",
        "channel": "Tuyển dụng mạng xã hội",
        "difficulty": "Dễ",
        "prompt": "Quảng cáo Facebook: 'Việc nhẹ lương cao tại nhà — Like video TikTok nhận 500k/ngày, nạp 200k mở khóa nhiệm vụ VIP tại hxxps://ctv-tiktok-nhiemvu[.]vip'",
        "artifact": "hxxps://ctv-tiktok-nhiemvu[.]vip",
        "answer": "scam",
        "explanation_vi": "LỪA ĐẢO 'VIỆC NHẸ LƯƠNG CAO'! Kịch bản kinh điển dụ nạp tiền làm nhiệm vụ để chiếm đoạt + đuôi tên miền rủi ro cao '.vip'.",
    },
    {
        "id": "q15",
        "channel": "Mã QR dán trên bãi gửi xe",
        "difficulty": "Khó",
        "prompt": "Bãi gửi xe có miếng giấy mã QR bị dán đè lên biển cũ. Quét bằng Lá Chắn Số thấy QR dẫn tới web 'hxxp://103.82.44[.]12:8080/momo-pay/otp.php'.",
        "artifact": "hxxp://103.82.44[.]12:8080/momo-pay/otp.php",
        "answer": "scam",
        "explanation_vi": "LỪA ĐẢO QUISHING! Mã QR thanh toán bị dán đè dẫn tới địa chỉ IP trần không có HTTPS ('http://103.82...'), đòi nhập OTP MoMo!",
    },
    {
        "id": "q16",
        "channel": "Cửa hàng ứng dụng / Web chính chủ",
        "difficulty": "Dễ",
        "prompt": "Link xem hướng dẫn sử dụng trên trang chính chủ của Ví MoMo: 'https://momo.vn/huong-dan'",
        "artifact": "https://momo.vn/huong-dan",
        "answer": "safe",
        "explanation_vi": "AN TOÀN! 'momo.vn' là tên miền chính thức duy nhất của Ví MoMo tại Việt Nam.",
    },
    {
        "id": "q17",
        "channel": "Quốc tế hóa Punycode (IDN)",
        "difficulty": "Rất khó",
        "prompt": "Lá Chắn Số phân tích 1 đường link trông giống chữ thường nhưng tên miền thật dạng Punycode là 'hxxps://xn--vietcmbank-89a[.]com/login'.",
        "artifact": "hxxps://xn--vietcmbank-89a[.]com/login",
        "answer": "scam",
        "explanation_vi": "LỪA ĐẢO HOMOGRAPH / PUNYCODE! Tiền tố 'xn--' báo hiệu kẻ gian trộn ký tự bảng chữ cái khác (như Cyrillic) giả dạng chữ Latin để đánh lừa mắt thường!",
    },
    {
        "id": "q18",
        "channel": "Tin nhắn Zalo người thân",
        "difficulty": "Trung bình",
        "prompt": "Tài khoản Zalo của người cô nhắn: 'Cháu chuyển gấp 3 triệu vào STK người bạn này cho cô, điện thoại cô đang hỏng mic đừng gọi nhé!'",
        "artifact": "Nhắn vay tiền gấp + STK lạ + bảo 'đừng gọi điện'",
        "answer": "scam",
        "explanation_vi": "LỪA ĐẢO CHIẾM TÀI KHOẢN NGƯỜI THÂN! Luôn dùng điện thoại gọi số di động thật (không gọi qua chat) để xác minh giọng nói trước khi chuyển tiền!",
    },
]


def get_simulator_questions_public() -> list[dict[str, Any]]:
    """Trả danh sách câu hỏi (không kèm đáp án để chống xem trước, chấm điểm ở server)."""
    return [
        {
            "id": q["id"],
            "channel": q["channel"],
            "difficulty": q["difficulty"],
            "prompt": q["prompt"],
            "artifact": q["artifact"],
        }
        for q in SIMULATOR_QUESTIONS
    ]


def evaluate_simulator_submission(
    *,
    player_name: str,
    school_or_class: str,
    answers: list[dict[str, Any]],
    mode: str = "full18",
) -> dict[str, Any]:
    """
    Chấm điểm minh bạch chống gian lận:
    - Chế độ `quick6`: tính trên đủ 6 câu đầu (tối thiểu 6 câu mới được ghi bảng xếp hạng)
    - Chế độ `full18` (mặc định): luôn chia trên tổng đủ 18 câu (chọn 2/18 câu không thể đạt 100%!)
    """
    by_id = {q["id"]: q for q in SIMULATOR_QUESTIONS}
    choice_map = {
        str(a.get("id", "")): str(a.get("choice", "")).lower().strip()
        for a in answers
        if str(a.get("id", "")) in by_id
    }

    if mode == "quick6":
        target_ids = [q["id"] for q in SIMULATOR_QUESTIONS[:6]]
    else:
        target_ids = [q["id"] for q in SIMULATOR_QUESTIONS]

    total = len(target_ids)
    answered_in_target = sum(1 for qid in target_ids if choice_map.get(qid) in ("safe", "scam"))
    is_complete = answered_in_target == total

    correct = 0
    breakdown: list[dict[str, Any]] = []
    for qid in target_ids:
        q = by_id[qid]
        user_choice = choice_map.get(qid, "")
        is_right = user_choice == q["answer"]
        if is_right:
            correct += 1
        breakdown.append(
            {
                "id": qid,
                "channel": q["channel"],
                "user_choice": user_choice or "chua_chon",
                "correct_answer": q["answer"],
                "is_correct": is_right,
                "explanation_vi": q["explanation_vi"],
            }
        )

    score_pct = int(round(correct / max(1, total) * 100))
    if not is_complete:
        badge = f"Chưa hoàn tất ({answered_in_target}/{total} câu — hãy làm đủ để lên Bảng xếp hạng)"
    elif score_pct >= 90:
        badge = "Đại sứ An toàn mạng (Hạng S)"
    elif score_pct >= 75:
        badge = "Hiệp sĩ Lá Chắn Số (Hạng A)"
    elif score_pct >= 55:
        badge = "Hộ vệ Số Tập sự (Hạng B)"
    else:
        badge = "Tân binh Cần rèn phản xạ (Hạng C)"

    safe_name = (player_name or "Học sinh THPT").strip()[:60] or "Học sinh THPT"
    safe_school = (school_or_class or "THPT").strip()[:80] or "THPT"
    now_iso = datetime.now(timezone.utc).isoformat()

    # Chỉ ghi nhận lên Bảng xếp hạng khi người chơi hoàn thành ĐỦ toàn bộ câu của chế độ!
    saved_to_leaderboard = False
    if is_complete:
        with _connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO simulator_scores (
                    created_at, player_name, school_or_class, correct_count,
                    total_count, score_pct, badge_title
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (now_iso, safe_name, safe_school, correct, total, score_pct, badge),
            )
            row_id = cur.lastrowid
        if row_id is not None:
            # Không gửi `id` cục bộ để Turso tự tăng AUTOINCREMENT — tránh ghi đè bản ghi cũ nếu hydration từng gián đoạn!
            replicate_write(
                """
                INSERT INTO simulator_scores (
                    created_at, player_name, school_or_class, correct_count,
                    total_count, score_pct, badge_title
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (now_iso, safe_name, safe_school, correct, total, score_pct, badge),
            )
        saved_to_leaderboard = True

    return {
        "player_name": safe_name,
        "school_or_class": safe_school,
        "mode": mode,
        "answered_count": answered_in_target,
        "correct_count": correct,
        "total_count": total,
        "score_pct": score_pct,
        "badge_title": badge,
        "saved_to_leaderboard": saved_to_leaderboard,
        "breakdown": breakdown,
    }


def get_simulator_leaderboard(limit: int = 15) -> list[dict[str, Any]]:
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT created_at, player_name, school_or_class, correct_count,
                   total_count, score_pct, badge_title
            FROM simulator_scores
            ORDER BY score_pct DESC, correct_count DESC, created_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]
