"""
Cấp 45 (🛡️) — Bộ Kiểm tra Tin Tuyển dụng 'Việc nhẹ Lương cao' (Job Scam Auditor):
- Phát hiện 4 nhóm dấu hiệu lừa đảo tuyển dụng nhắm vào học sinh, sinh viên & người tìm việc tại Việt Nam:
  1. Đòi đặt cọc / phí giữ chỗ / phí đồng phục / phí hồ sơ / phí mở tài khoản
  2. Kéo sang Telegram / Zalo làm nhiệm vụ like/follow/chốt đơn ảo nạp tiền nhận hoa hồng
  3. Mức lương phi thực tế ("500k–2 triệu/ngày", "không cần kinh nghiệm", "chỉ cần điện thoại 1–2 giờ")
  4. Thiếu thông tin doanh nghiệp minh bạch (không có tên công ty/MST/địa chỉ thật) hoặc gắn link lừa đảo!
"""

from __future__ import annotations

import re
from typing import Any

from app.services.message_link_auditor import audit_links_in_message

DEPOSIT_FEE_KWS = (
    "đặt cọc", "đóng cọc", "phí giữ chỗ", "phí hồ sơ", "phí đồng phục",
    "phí đào tạo", "phí kích hoạt", "phí mở tài khoản", "chuyển khoản xác nhận",
    "nộp phí trước", "nạp vốn", "nạp tiền làm nhiệm vụ", "chuyển trước",
)
TASK_SCAM_KWS = (
    "làm nhiệm vụ", "chốt đơn", "tăng tương tác", "thả tim", "like video",
    "đánh giá 5 sao", "tải telegram", "nhóm telegram", "liên hệ telegram",
    "kết bạn zalo nhận việc", "cộng tác viên shopee", "cộng tác viên tiktok",
    "cộng tác viên tiki", "hoa hồng 20%", "hoa hồng 30%", "hoàn tiền ngay sau 5 phút",
)
UNREALISTIC_PAY_KWS = (
    "việc nhẹ lương cao", "không cần kinh nghiệm", "không cần bằng cấp",
    "chỉ cần điện thoại", "làm tại nhà 1-2 giờ", "làm 1-2 tiếng",
    "thu nhập 500k", "thu nhập 1 triệu", "thu nhập 2 triệu", "500k/ngày",
    "1 triệu/ngày", "2 triệu/ngày", "nhận lương trong ngày", "rút tiền ngay",
)
LEGIT_EMPLOYER_HINTS = (
    "mã số thuế", "mst:", "hợp đồng lao động", "bảo hiểm xã hội", "bhxh",
    "phỏng vấn trực tiếp tại văn phòng", "tầng ", "quận ", "phường ", "công ty tnhh", "công ty cổ phần",
)
UNREALISTIC_SALARY_RE = re.compile(
    r"(?:500\s?k|[1-9]\s?(?:triệu|tr|cu)|[5-9]\d{2}\.000)\s*/\s*(?:ngày|buổi|giờ|tiếng)",
    re.IGNORECASE,
)


def audit_job_posting(text: str) -> dict[str, Any]:
    raw = (text or "").strip()
    if not raw:
        raise ValueError("Vui lòng dán nội dung tin tuyển dụng cần kiểm tra.")
    lower = raw.lower()

    signals: list[dict[str, Any]] = []
    score = 0

    fee_hits = [k for k in DEPOSIT_FEE_KWS if k in lower]
    if fee_hits:
        score += 50
        signals.append(
            {
                "code": "UPFRONT_DEPOSIT_FEE",
                "severity": "danger",
                "title_vi": "Đòi đóng cọc / phí giữ chỗ / nạp tiền trước khi làm việc",
                "matched": fee_hits[:5],
                "explanation_vi": "Doanh nghiệp tuyển dụng hợp pháp KHÔNG BAO GIỜ thu tiền cọc, phí hồ sơ hay yêu cầu nạp tiền ứng vốn trước!",
            }
        )

    task_hits = [k for k in TASK_SCAM_KWS if k in lower]
    if task_hits:
        score += 45 if len(task_hits) >= 2 else 30
        signals.append(
            {
                "code": "TELEGRAM_TASK_SCAM",
                "severity": "danger",
                "title_vi": "Kéo sang Telegram/Zalo làm nhiệm vụ like, đánh giá, chốt đơn ảo",
                "matched": task_hits[:5],
                "explanation_vi": "Đây là mô hình lừa đảo 'nuôi béo rồi thịt': trả thưởng nhỏ 1–2 đơn đầu rồi dụ nạp hàng chục triệu làm đơn lớn.",
            }
        )

    pay_hits = [k for k in UNREALISTIC_PAY_KWS if k in lower]
    if UNREALISTIC_SALARY_RE.search(raw):
        pay_hits.append("mức thu nhập/ngày-giờ cao bất thường")
    if len(pay_hits) >= 2:
        score += 32
        signals.append(
            {
                "code": "UNREALISTIC_SALARY_PROMISE",
                "severity": "warning",
                "title_vi": "Hứa hẹn 'Việc nhẹ lương cao' phi thực tế, không cần kỹ năng",
                "matched": pay_hits[:5],
                "explanation_vi": "Mức thu nhập hàng trăm nghìn đến tiền triệu/ngày cho công việc chỉ cần bấm điện thoại là mồi nhử kinh điển.",
            }
        )

    legit_hits = [k for k in LEGIT_EMPLOYER_HINTS if k in lower]
    if not legit_hits and len(raw) >= 40 and score >= 25:
        score += 14
        signals.append(
            {
                "code": "MISSING_EMPLOYER_IDENTITY",
                "severity": "warning",
                "title_vi": "Thiếu thông tin pháp lý nhà tuyển dụng (Tên công ty, Mã số thuế, Địa chỉ phỏng vấn, Hợp đồng)",
                "matched": [],
                "explanation_vi": "Tin tuyển dụng mập mờ pháp nhân nhằm trốn trách nhiệm sau khi nạn nhân đã chuyển tiền.",
            }
        )
    elif len(legit_hits) >= 2 and score == 0:
        signals.append(
            {
                "code": "LEGIT_EMPLOYER_CUES",
                "severity": "info",
                "title_vi": "Có thông tin pháp nhân / phỏng vấn / chế độ hợp đồng rõ ràng",
                "matched": legit_hits[:4],
                "explanation_vi": "Vẫn nên đối chiếu Mã số thuế công ty trên trang masothue.com hoặc dangkykinhdoanh.gov.vn trước khi đi làm.",
            }
        )

    link_audit = audit_links_in_message(raw, max_links=10)
    if link_audit["dangerous_count"] > 0:
        score = max(score + 35, 85)
        signals.append(
            {
                "code": "JOB_DANGEROUS_LINK",
                "severity": "danger",
                "title_vi": f"Tin tuyển dụng kèm {link_audit['dangerous_count']} đường link độc hại / giả mạo",
                "matched": [x["defanged_url"] for x in link_audit["links"] if x["verdict"] == "dangerous"][:3],
                "explanation_vi": link_audit["summary_vi"],
            }
        )

    score = max(0, min(100, score))
    if score >= 61:
        verdict, label = "dangerous", "Nguy hiểm cao — Bẫy tuyển dụng lừa đảo!"
        rec = "TUYỆT ĐỐI KHÔNG đóng cọc, không nạp tiền làm nhiệm vụ, không cài app lạ hay gửi ảnh CCCD 2 mặt!"
    elif score >= 26:
        verdict, label = "suspicious", "Cần cảnh giác"
        rec = "Kiểm tra kỹ Mã số thuế doanh nghiệp, yêu cầu phỏng vấn trực tiếp tại trụ sở và không đóng bất kỳ khoản phí nào trước."
    else:
        verdict, label = "safe", "Chưa thấy dấu hiệu lừa đảo tuyển dụng"
        rec = "Vẫn luôn đối chiếu địa chỉ công ty, ký hợp đồng lao động rõ ràng và không nộp phí giữ chỗ."

    return {
        "risk_score": score,
        "verdict": verdict,
        "verdict_label": label,
        "signals": signals,
        "link_audit": link_audit,
        "recommendation_vi": rec,
    }
