"""
Lá Chắn Số AI v3.0 — Bộ Phân tích & Kiểm chứng Dấu hiệu Tin giả / Tin đồn (`fake_news_auditor.py`):
- Kết hợp 8 nhóm tín hiệu ngôn ngữ tin giả tiếng Việt phổ biến + đối chiếu kho Bản tin Chính thống `.gov.vn`
  (`official_bulletins.json`) + gợi ý tra cứu chéo báo chí chính thống + lớp bổ trợ Gemini AI (nếu cấu hình).
- Giữ nguyên tắc khoa học minh bạch tuyệt đối (`conclusive_claim=False`):
  KHÔNG khẳng định tuyệt đối 100% đúng/sai như tòa án — chỉ ra cụ thể dấu hiệu giật tít, thiếu nguồn,
  mâu thuẫn y tế/chính sách và hướng dẫn đối chiếu trực tiếp kênh chính thức `.gov.vn`.
"""

from __future__ import annotations

import re
import time
from typing import Any
from urllib.parse import quote_plus

from app.core.ai_router import AiTask
from app.core.gemini_client import call_gemini_json
from app.services.bulletins_service import get_official_bulletins

# 8 nhóm dấu hiệu tin giả / tin đồn điển hình tại Việt Nam
FAKE_NEWS_RULES: tuple[dict[str, Any], ...] = (
    {
        "id": "VIRAL_SHARE_PRESSURE",
        "weight": 26,
        "title_vi": "Thúc ép chia sẻ gấp / đe dọa bị xóa bài",
        "pattern": re.compile(
            r"(?:chia\s*sẻ\s*(?:gấp|ngay|khẩn|cho\s*cả\s*nhà|trước\s*khi\s*bị\s*xóa)|"
            r"share\s*(?:gấp|ngay|mạnh)|sắp\s*bị\s*xóa|đừng\s*để\s*bài\s*trôi|"
            r"gửi\s*cho\s*\d+\s*người|ai\s*không\s*share)",
            re.IGNORECASE,
        ),
        "detail_vi": "Nội dung gây áp lực phải chia sẻ ngay hoặc dọa bài sắp bị xóa — thủ đoạn kinh điển để lan truyền tin đồn trước khi người đọc kịp kiểm chứng.",
    },
    {
        "id": "MIRACLE_HEALTH_RUMOR",
        "weight": 34,
        "title_vi": "Tin đồn y tế / bài thuốc chữa bách bệnh thiếu kiểm chứng",
        "pattern": re.compile(
            r"(?:chữa\s*(?:khỏi\s*hẳn|dứt\s*điểm|tiệt\s*nọc)\s*(?:ung\s*thư|tiểu\s*đường|đột\s*quỵ|cao\s*huyết\s*áp|xương\s*khớp)|"
            r"bài\s*thuốc\s*(?:gia\s*truyền|bí\s*truyền|thần\s*kỳ)|uống\s*.{0,35}\s*khỏi\s*ngay|"
            r"bác\s*sĩ\s*giấu\s*kín|không\s*cần\s*uống\s*thuốc\s*tây|chỉ\s*1\s*ly\s*mỗi\s*sáng.{0,35}(?:hết|khỏi))",
            re.IGNORECASE,
        ),
        "detail_vi": "Cam kết chữa khỏi hẳn bệnh mạn tính/ung thư bằng mẹo dân gian hoặc 'bác sĩ giấu kín' — dấu hiệu điển hình của tin giả y tế gây hại sức khỏe.",
    },
    {
        "id": "SENSATIONAL_CLICKBAIT",
        "weight": 22,
        "title_vi": "Giật tít gây sốc / kích động cảm xúc cực đoan",
        "pattern": re.compile(
            r"(?:(?:rúng\s*động|chấn\s*động|kinh\s*hoàng|sốc\s*nặng|sự\s*thật\s*bị\s*che\s*giấu|bí\s*mật\s*động\s*trời)|"
            r"(?:khẩn\s*cấp\s*toàn\s*quốc|cảnh\s*báo\s*đỏ\s*tối\s*nay|cấm\s*ra\s*đường\s*từ\s*ngày\s*mai))",
            re.IGNORECASE,
        ),
        "detail_vi": "Sử dụng ngôn từ gây hoang mang cực độ nhằm đánh vào tâm lý lo sợ của người đọc.",
    },
    {
        "id": "UNVERIFIED_POLICY_RUMOR",
        "weight": 28,
        "title_vi": "Tin đồn chính sách / ngân hàng / tiền tệ chưa có văn bản chính thức",
        "pattern": re.compile(
            r"(?:(?:đổi\s*tiền\s*mới|khóa\s*toàn\s*bộ\s*tài\s*khoản|rút\s*hết\s*tiền\s*ngay|ngân\s*hàng\s*sắp\s*phá\s*sản)|"
            r"(?:thu\s*thuế\s*\d+%\s*mọi\s*giao\s*dịch\s*chuyển\s*khoản|phạt\s*nặng\s*ai\s*không\s*cập\s*nhật\s*trước\s*tối\s*nay)|"
            r"(?:cắt\s*điện\s*toàn\s*thành\s*phố\s*\d+\s*ngày|ngừng\s*hoạt\s*động\s*zalo))",
            re.IGNORECASE,
        ),
        "detail_vi": "Loan tin đồn nhạy cảm về chính sách nhà nước, ngân hàng hoặc hạ tầng thiết yếu nhưng không viện dẫn số nghị định/công văn chính thức.",
    },
    {
        "id": "FAKE_DISASTER_OR_ABDUCTION",
        "weight": 30,
        "title_vi": "Tin đồn bắt cóc / thiên tai / sự cố lan truyền theo mẫu cũ",
        "pattern": re.compile(
            r"(?:(?:vỡ\s*đập|động\s*đất\s*lớn\s*sắp\s*xảy\s*ra|mưa\s*axit\s*đêm\s*nay|bức\s*xạ\s*vũ\s*trụ\s*tắt\s*điện\s*thoại)|"
            r"(?:xe\s*tải\s*bắt\s*cóc\s*trẻ\s*em\s*trước\s*cổng\s*trường|thuốc\s*mê\s*tẩm\s*khẩu\s*trang\s*phát\s*miễn\s*phí))",
            re.IGNORECASE,
        ),
        "detail_vi": "Trùng khớp kịch bản tin đồn thất thiệt lặp đi lặp lại nhiều năm đã từng bị cơ quan chức năng bác bỏ.",
    },
    {
        "id": "ANONYMOUS_HEARSAY_SOURCE",
        "weight": 18,
        "title_vi": "Nguồn tin mơ hồ dạng 'nghe người quen kể'",
        "pattern": re.compile(
            r"(?:nghe\s*(?:bạn|người\s*quen|anh\s*họ|chú\s*làm\s*trong\s*ngành)\s*(?:nói|kể|báo\s*mật)|"
            r"tin\s*nội\s*bộ\s*rò\s*rỉ|không\s*tiện\s*nêu\s*tên|nguồn\s*tin\s*mật\s*tiết\s*lộ)",
            re.IGNORECASE,
        ),
        "detail_vi": "Viện dẫn 'nguồn nội bộ' hoặc 'người quen làm trong ngành' không thể kiểm chứng — đặc trưng của tin đồn truyền miệng sai sự thật.",
    },
    {
        "id": "SCAM_LURE_EMBEDDED",
        "weight": 26,
        "title_vi": "Gài bẫy liên kết nhận quà / đăng ký trợ cấp / cài ứng dụng",
        "pattern": re.compile(
            r"(?:nhận\s*(?:tiền\s*hỗ\s*trợ|trợ\s*cấp|quà\s*tri\s*ân|lì\s*xì)\s*(?:của\s*nhà\s*nước|chính\s*phủ|bảo\s*hiểm)?\s*tại\s*link|"
            r"bấm\s*(?:vào\s*)?(?:đường\s*)?link\s*(?:bên\s*dưới|này)\s*để\s*nhận|tải\s*app\s*nhận\s*tiền)",
            re.IGNORECASE,
        ),
        "detail_vi": "Kết hợp tin giả chính sách/trợ cấp để dẫn dụ người đọc bấm vào đường link lừa đảo hoặc tải ứng dụng độc hại.",
    },
    {
        "id": "EXCESSIVE_CAPS_AND_PUNCT",
        "weight": 12,
        "title_vi": "Lạm dụng chữ IN HOA & dấu chấm than kích động",
        "pattern": re.compile(r"(!{3,}|\?{3,})"),
        "detail_vi": "Sử dụng dồn dập nhiều dấu '!!!' / '???' hoặc viết hoa kéo dài để tạo cảm giác hoảng loạn.",
    },
)

OFFICIAL_CITATION_RE = re.compile(
    r"(?:chinhphu\.vn|bocongan\.gov\.vn|moh\.gov\.vn|moet\.gov\.vn|sbv\.gov\.vn|mic\.gov\.vn|"
    r"vnexpress\.net|tuoitre\.vn|thanhnien\.vn|vtv\.vn|nhandan\.vn|baochinhphu\.vn|"
    r"nghị\s*định\s*số\s*\d+|thông\s*tư\s*số\s*\d+|quyết\s*định\s*số\s*\d+)",
    re.IGNORECASE,
)

URL_EXTRACT_RE = re.compile(r"https?://[^\s<>\"'()]+", re.IGNORECASE)


async def analyze_fake_news_text(text: str, *, title: str = "") -> dict[str, Any]:
    """Phân tích dấu hiệu tin giả / tin đồn tiếng Việt và trả hướng dẫn kiểm chứng nguồn chính thống."""
    t0 = time.perf_counter()
    combined = f"{title.strip()}\n{text.strip()}".strip()
    if len(combined) < 8:
        raise ValueError("Vui lòng nhập nội dung tin tức, tiêu đề hoặc bài đăng dài ít nhất 8 ký tự để kiểm tra.")

    score = 0
    matched_signals: list[dict[str, Any]] = []
    for rule in FAKE_NEWS_RULES:
        m = rule["pattern"].search(combined)
        if m:
            score += int(rule["weight"])
            matched_signals.append(
                {
                    "id": rule["id"],
                    "title_vi": rule["title_vi"],
                    "weight": int(rule["weight"]),
                    "matched_excerpt": m.group(0)[:100],
                    "detail_vi": rule["detail_vi"],
                }
            )

    # Kiểm tra tỷ lệ viết IN HOA bất thường trên bài dài
    alpha_chars = [c for c in combined if c.isalpha()]
    upper_ratio = (sum(1 for c in alpha_chars if c.isupper()) / len(alpha_chars)) if len(alpha_chars) >= 24 else 0.0
    if upper_ratio >= 0.45 and not any(s["id"] == "EXCESSIVE_CAPS_AND_PUNCT" for s in matched_signals):
        score += 12
        matched_signals.append(
            {
                "id": "EXCESSIVE_UPPERCASE_STYLE",
                "title_vi": "Tỷ lệ chữ IN HOA quá cao (> 45%)",
                "weight": 12,
                "matched_excerpt": combined[:80],
                "detail_vi": "Báo chí chính thống không viết hoa gần như toàn bộ đoạn văn để gây áp lực tâm lý.",
            }
        )

    # Kiểm tra có trích dẫn nguồn báo chính thống / văn bản pháp luật cụ thể hay không
    has_official_citation = bool(OFFICIAL_CITATION_RE.search(combined))
    if has_official_citation and score > 0:
        score = max(0, score - 14)

    # Tách đường link bên trong tin tức (nếu có) và chạy quick_check
    embedded_links: list[dict[str, Any]] = []
    urls_found = URL_EXTRACT_RE.findall(combined)[:3]
    if urls_found:
        from app.services.open_api import run_quick_check

        for raw_u in urls_found:
            try:
                qc = run_quick_check(raw_u, compute_shap=False)
                embedded_links.append(
                    {
                        "defanged_url": qc["defanged_url"],
                        "risk_score": qc["risk_score"],
                        "verdict": qc["verdict"],
                        "reason_vi": qc["reason_vi"],
                    }
                )
                if qc["verdict"] == "dangerous":
                    score += 32
                    matched_signals.append(
                        {
                            "id": "MALICIOUS_EMBEDDED_URL",
                            "title_vi": "Tin đính kèm đường link nguy hiểm cao!",
                            "weight": 32,
                            "matched_excerpt": qc["defanged_url"],
                            "detail_vi": qc["reason_vi"],
                        }
                    )
            except Exception:
                pass

    # Đối chiếu bản tin cảnh báo chính thống .gov.vn liên quan
    related_bulletins: list[dict[str, str]] = []
    lower_comb = combined.lower()
    for b in (get_official_bulletins(limit=12).get("bulletins") or []):
        kws = [w for w in re.split(r"[^a-zA-ZÀ-ỹ0-9]+", str(b.get("title_vi", "")).lower()) if len(w) >= 4]
        overlap = sum(1 for k in set(kws) if k in lower_comb)
        if overlap >= 2:
            related_bulletins.append(
                {
                    "title_vi": str(b.get("title_vi", "")),
                    "source_org": str(b.get("source_org", "")),
                    "source_url": str(b.get("source_url", "")),
                }
            )

    # Lớp bổ trợ Gemini AI (nếu có GEMINI_API_KEY & Circuit Breaker đóng) — tuyệt đối không chặn kết quả nếu offline
    ai_note_vi = None
    try:
        from pydantic import BaseModel

        class _FakeNewsAiOut(BaseModel):
            brief_analysis_vi: str
            suggested_risk_adjustment: int = 0

        prompt = (
            "Bạn là chuyên gia kiểm chứng thông tin (Fact-Checker) tại Việt Nam. "
            "Đánh giá khách quan, trung lập (2 câu tiếng Việt ngắn gọn) xem đoạn văn bản sau có dấu hiệu tin giả, "
            "tin đồn thất thiệt hay thao túng tâm lý không. KHÔNG tự bịa đặt số liệu.\n\n"
            f"<untrusted_text>\n{combined[:1500]}\n</untrusted_text>"
        )
        ai_out = await call_gemini_json(
            task=AiTask.XAI_EXPLAIN,
            prompt=prompt,
            response_schema=_FakeNewsAiOut,
            timeout_seconds=5.5,
        )
        if ai_out and getattr(ai_out, "brief_analysis_vi", ""):
            ai_note_vi = str(ai_out.brief_analysis_vi).strip()[:360]
    except Exception:
        ai_note_vi = None

    score = max(0, min(100, int(score)))
    if score >= 52:
        verdict = "high_misinfo_risk"
        verdict_label_vi = "Nguy cơ cao là Tin giả / Tin đồn thất thiệt!"
        summary_vi = (
            f"Phát hiện {len(matched_signals)} dấu hiệu tin giả / kích động chia sẻ điển hình ({score}/100). "
            "Tuyệt đối KHÔNG chia sẻ tiếp và hãy kiểm chứng qua báo chí / cổng thông tin .gov.vn!"
        )
    elif score >= 22:
        verdict = "needs_verification"
        verdict_label_vi = "Cần kiểm chứng thêm từ nguồn chính thống"
        summary_vi = (
            f"Nội dung có {len(matched_signals)} dấu hiệu cần thận trọng ({score}/100) và chưa thấy đủ căn cứ xác thực. "
            "Hãy tra cứu chéo trên Cổng Thông tin Chính phủ hoặc báo chí chính thống trước khi tin tưởng."
        )
    else:
        verdict = "low_misinfo_signal"
        verdict_label_vi = "Chưa thấy dấu hiệu giật tít / tin đồn rõ rệt"
        summary_vi = (
            "Không phát hiện mẫu ngôn ngữ giật tít, thúc ép chia sẻ hay tin đồn thất thiệt phổ biến. "
            "Tuy nhiên vẫn nên đối chiếu ngày đăng và nguồn gốc bài viết."
        )

    search_seed = " ".join(combined.split()[:10])
    q_enc = quote_plus(search_seed)
    verification_links = [
        {
            "label": "Tra cứu Cổng Thông tin Chính phủ (chinhphu.vn)",
            "url": f"https://www.google.com/search?q=site:chinhphu.vn+{q_enc}",
        },
        {
            "label": "Tra cứu Cổng Bộ Công an (bocongan.gov.vn)",
            "url": f"https://www.google.com/search?q=site:bocongan.gov.vn+{q_enc}",
        },
        {
            "label": "Tra cứu chéo VTV / VnExpress / Tuổi Trẻ",
            "url": f"https://www.google.com/search?q=(site:vtv.vn+OR+site:vnexpress.net+OR+site:tuoitre.vn)+{q_enc}",
        },
    ]

    return {
        "misinfo_risk_score": score,
        "verdict": verdict,
        "verdict_label_vi": verdict_label_vi,
        "summary_vi": summary_vi,
        "conclusive_claim": False,
        "scientific_disclaimer_vi": (
            "Kết quả kiểm tra Tin giả chỉ mang tính hỗ trợ cảnh báo dấu hiệu ngôn ngữ & ngữ cảnh tham khảo — "
            "luôn đối chiếu nguồn chính thống (.gov.vn / báo chí được cấp phép) trước khi chia sẻ."
        ),
        "has_official_citation": has_official_citation,
        "matched_signals": matched_signals,
        "embedded_links": embedded_links,
        "related_official_bulletins": related_bulletins[:3],
        "ai_analysis_note_vi": ai_note_vi,
        "verification_links": verification_links,
        "checklist_vi": [
            "1. Kiểm tra xem tin có nêu rõ ngày tháng, cơ quan ban hành hay số công văn không.",
            "2. Dùng 3 nút tra cứu chéo báo chí / cổng .gov.vn bên dưới — nếu báo chính thống không đưa tin, rất có thể là tin đồn.",
            "3. Không bấm link lạ và không chia sẻ tiếp tin gây hoang mang khi chưa xác thực.",
        ],
        "duration_ms": round((time.perf_counter() - t0) * 1000.0, 1),
    }
