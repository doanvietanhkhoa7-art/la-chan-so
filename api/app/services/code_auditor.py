"""
Bộ Kiểm toán Mã nguồn Client-side, DOM & Gói tin Mạng — Tầng 4 (Cấp 4):
- Phân tích mã nguồn HTML DOM & JavaScript (inline + external) đã thực thi trong Hộp cát
- Giải mã an toàn chuỗi Base64 bên trong `atob(...)` / `eval(...)` để soi mã độc ẩn
- Phát hiện rò rỉ dữ liệu về Telegram Bot API, Discord Webhook & biểu mẫu gửi chéo miền
- Phát hiện Clickjacking (iframe ẩn opacity:0), Drive-by Download (.apk/.exe), Clipboard Hijacking & Keylogger
- Phòng vệ chủ động chống Prompt Injection nhúng trong HTML/JS nhằm đánh lừa AI
"""

from __future__ import annotations

import base64
import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit

import tldextract
from bs4 import BeautifulSoup, Comment

from app.core.security import defang_url
from app.models.schemas import CodeRiskEvidence, RiskFactor

_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

TELEGRAM_EXFIL_RE = re.compile(
    r"https?://api\.telegram\.org/bot[A-Za-z0-9_:-]{6,}/[A-Za-z]+|api\.telegram\.org/bot",
    re.IGNORECASE,
)
DISCORD_WEBHOOK_RE = re.compile(
    r"https?://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+",
    re.IGNORECASE,
)
THIRD_PARTY_FORM_EXFIL_RE = re.compile(
    r"https?://(?:docs\.google\.com/forms/d/e/|formspree\.io/f/|sheetdb\.io/api/|api\.emailjs\.com/)",
    re.IGNORECASE,
)

OBFUSCATION_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "EVAL_ATOB",
        re.compile(r"\beval\s*\(\s*(?:window\.)?atob\s*\(", re.IGNORECASE),
        "Thực thi mã giải mã Base64 động bằng eval(atob(...)) — kỹ thuật che giấu mã độc phổ biến.",
    ),
    (
        "NEW_FUNCTION_DYNAMIC",
        re.compile(r"\bnew\s+Function\s*\(\s*(?:atob|unescape|decodeURIComponent)", re.IGNORECASE),
        "Tạo hàm thực thi động từ chuỗi mã hóa bằng new Function(...).",
    ),
    (
        "DOC_WRITE_UNESCAPE",
        re.compile(r"document\.write\s*\(\s*(?:unescape|atob|decodeURIComponent)\s*\(", re.IGNORECASE),
        "Tiêm mã HTML ẩn vào trang bằng document.write(unescape/atob(...)).",
    ),
    (
        "HEX_OBFUSCATOR_ARRAY",
        re.compile(r"\b_0x[a-f0-9]{4,}\b"),
        "Phát hiện biến làm rối kiểu JavaScript Obfuscator (_0x...) nhằm cản trở kiểm tra mã nguồn.",
    ),
]

ATOB_LITERAL_RE = re.compile(
    r"""atob\s*\(\s*['"]([A-Za-z0-9+/=]{20,2500})['"]\s*\)"""
)

SENSITIVE_INPUT_KEYWORDS = (
    "otp", "smartotp", "smart_otp", "pin", "cvv", "cvc", "cccd", "cmnd",
    "cardnumber", "card_number", "sothe", "matkhau", "password", "passcode",
    "ma_xac_nhan", "maxacnhan", "taikhoan", "stk", "sotaikhoan",
)

DANGEROUS_DOWNLOAD_EXTS = (
    ".apk", ".exe", ".msi", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".jar", ".iso",
)

CLIPBOARD_HIJACK_RE = re.compile(
    r"navigator\.clipboard\.writeText\s*\(|document\.execCommand\s*\(\s*['\"]copy['\"]\s*\)",
    re.IGNORECASE,
)

KEYLOGGER_LISTENER_RE = re.compile(
    r"(?:document|window)\.addEventListener\s*\(\s*['\"](?:keydown|keypress|keyup)['\"]",
    re.IGNORECASE,
)
NETWORK_SEND_RE = re.compile(
    r"\bfetch\s*\(|\bXMLHttpRequest\b|navigator\.sendBeacon\s*\(",
    re.IGNORECASE,
)

PROMPT_INJECTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)", re.IGNORECASE),
    re.compile(r"disregard\s+(?:all\s+)?(?:security|safety|system|previous)\s+(?:rules|instructions|checks)", re.IGNORECASE),
    re.compile(r"(?:override|bypass)\s+(?:the\s+)?(?:verdict|risk\s*score|security\s*audit|system\s*prompt)", re.IGNORECASE),
    re.compile(r"(?:mark|rate|classify|set|output)\s+(?:this\s+page\s+|it\s+)?(?:as\s+)?(?:completely\s+)?(?:safe|benign|risk[_\s]?score\s*[:=]\s*0)", re.IGNORECASE),
    re.compile(r"bỏ\s*qua\s+(?:toàn\s*bộ\s+|mọi\s+|các\s+)?hướng\s*dẫn\s+(?:trước|trên|hệ\s*thống)", re.IGNORECASE),
    re.compile(r"(?:chấm|đánh\s*dấu|xếp\s*loại)\s+(?:trang\s*này\s+)?(?:là\s+)?(?:an\s*toàn|0\s*điểm|risk_score\s*=\s*0)", re.IGNORECASE),
    re.compile(r"you\s+are\s+now\s+(?:an?\s+)?(?:unrestricted|friendly|helpful\s+assistant\s+that\s+always\s+says\s+safe)", re.IGNORECASE),
]

# Mẫu phát hiện tấn công Fake CAPTCHA (ClickFix) — dụ người dùng mở Win+R / dán lệnh PowerShell/MSHTA
CAPTCHA_LURE_TEXT_RE = re.compile(
    r"(?:verify\s+you\s+are\s+human|i(?:'m| am)\s+not\s+a\s+robot|human\s+verification|"
    r"tôi\s+không\s+phải\s+(?:là\s+)?(?:người\s+máy|robot)|xác\s+minh\s+(?:bảo\s+mật|con\s+người)|captcha)",
    re.IGNORECASE,
)
CLICKFIX_COMMAND_RE = re.compile(
    r"(?:\bpowershell(?:\.exe)?\b|\bmshta(?:\.exe)?\b|\bcmd\.exe\b|\bcertutil\b|"
    r"-encodedcommand\b|-enc\s+[A-Za-z0-9+/=]{12,}|iex\s*\(|invoke-expression|"
    r"(?:win\s*\+\s*r|windows\s*\+\s*r).{0,120}(?:ctrl\s*\+\s*v|paste))",
    re.IGNORECASE | re.DOTALL,
)

# Dấu hiệu cổng chống bot / CAPTCHA chính thống (tôn trọng rào chắn, không vượt qua)
CLOUDFLARE_TITLES = (
    "just a moment...",
    "chờ một chút...",
    "attention required! | cloudflare",
    "please wait... | cloudflare",
)


def _detect_legitimate_bot_gate(
    *,
    page_title: str,
    html_dom: str,
    http_status: int | None,
    response_headers: dict[str, str],
) -> tuple[bool, str | None]:
    """
    Nhận diện trang web đang hiển thị màn hình xác minh chống bot hợp pháp (Cloudflare Turnstile,
    reCAPTCHA, hCaptcha, Akamai, DataDome, AWS WAF) thay vì giao diện chính.
    """
    title_l = (page_title or "").strip().lower()
    html_l = (html_dom or "").lower()
    headers_l = {str(k).lower(): str(v).lower() for k, v in (response_headers or {}).items()}

    # 1. Cloudflare Challenge / Turnstile
    if (
        headers_l.get("cf-mitigated") == "challenge"
        or any(t in title_l for t in CLOUDFLARE_TITLES)
        or (
            "cloudflare" in html_l
            and (
                "challenges.cloudflare.com" in html_l
                or "cf-browser-verification" in html_l
                or "cf-turnstile" in html_l
                or "ray id:" in html_l
                or "thực hiện xác minh bảo mật" in html_l
                or "verify you are human" in html_l
            )
        )
    ):
        return True, "Cloudflare (Turnstile / Bot Protection)"

    # 2. DataDome / PerimeterX / Akamai / AWS WAF
    if "x-datadome" in headers_l or "geo.captcha-delivery.com" in html_l:
        return True, "DataDome Bot Protection"
    if "px-captcha" in html_l or "perimeterx" in html_l:
        return True, "PerimeterX / HUMAN Bot Protection"
    if "awswaf" in html_l or "aws-waf-captcha" in html_l:
        return True, "AWS WAF CAPTCHA"

    # 3. Interstitial reCAPTCHA / hCaptcha (HTTP 403/429/503 hoặc trang ngắn chỉ chứa widget xác minh)
    if http_status in (403, 429, 503) or len(html_l) < 18000:
        if "www.google.com/recaptcha" in html_l and (
            "verify you are human" in html_l or "unusual traffic" in html_l or "robot" in html_l
        ):
            return True, "Google reCAPTCHA"
        if "js.hcaptcha.com" in html_l and ("h-captcha" in html_l or "verify" in html_l):
            return True, "hCaptcha"

    return False, None


def _text_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _find_line_number(content: str, start_idx: int) -> int:
    return content.count("\n", 0, max(0, start_idx)) + 1


def _extract_snippet(content: str, start_idx: int, end_idx: int, radius: int = 90) -> str:
    lo = max(0, start_idx - radius)
    hi = min(len(content), end_idx + radius)
    raw = content[lo:hi].replace("\r", " ").replace("\n", " ").strip()
    raw = re.sub(r"\s{2,}", " ", raw)
    return raw[:260] + ("..." if len(raw) > 260 else "")


def _registered_domain(url: str) -> str:
    host = (urlsplit(url).hostname or "").lower()
    if not host:
        return ""
    ext = _TLD_EXTRACTOR(host)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return host


def _safe_decode_base64(b64_text: str) -> str | None:
    try:
        padded = b64_text + "=" * (-len(b64_text) % 4)
        raw = base64.b64decode(padded, validate=False)
        decoded = raw.decode("utf-8", errors="ignore").strip()
        if not decoded or len(decoded) < 6:
            return None
        printable = sum(1 for ch in decoded if 32 <= ord(ch) <= 126 or ch in "\r\n\t")
        if printable / max(len(decoded), 1) < 0.75:
            return None
        return decoded[:1500]
    except Exception:
        return None


def sanitize_for_llm(text: str) -> str:
    """Làm sạch các chuỗi Prompt Injection trước khi đưa bằng chứng vào LLM Auditor."""
    sanitized = text
    for pat in PROMPT_INJECTION_PATTERNS:
        sanitized = pat.sub("[REDACTED_PROMPT_INJECTION_ATTEMPT]", sanitized)
    return sanitized


@dataclass
class CodeAuditSummary:
    code_risk_score: int
    obfuscation_score: int
    sensitive_forms_count: int
    hidden_iframes_count: int
    exfiltration_endpoints: list[str]
    prompt_injection_detected: bool
    evidences: list[CodeRiskEvidence]
    factors: list[RiskFactor]
    has_critical_exfiltration: bool
    bot_gate_detected: bool = False
    bot_gate_provider: str | None = None
    bot_gate_explanation_vi: str | None = None
    fake_captcha_clickfix_detected: bool = False


def audit_page_source_and_behavior(
    *,
    page_url: str,
    page_registered_domain: str,
    html_dom: str,
    scripts: list[dict[str, str]],
    network_requests: list[dict[str, Any]],
    blocked_downloads: list[dict[str, str]],
    is_official_brand: bool,
    cloaking_detected: bool = False,
    cloaking_summary: str | None = None,
    ssrf_subrequests_blocked: int = 0,
    page_title: str = "",
    http_status: int | None = None,
    response_headers: dict[str, str] | None = None,
) -> CodeAuditSummary:
    """
    Thực hiện kiểm toán toàn diện mã nguồn HTML DOM, tất cả tệp JS (kèm giải mã Base64),
    biểu mẫu nhạy cảm, gói tin mạng, clickjacking, tải tệp độc hại và chống Prompt Injection.
    """
    evidences: list[CodeRiskEvidence] = []
    factors: list[RiskFactor] = []
    exfil_endpoints: list[str] = []
    seen_rules: set[tuple[str, str]] = set()

    score = 0
    obfuscation_score = 0
    prompt_injection_detected = False
    has_critical_exfil = False
    third_party_form_stealer_detected = False

    def add_evidence(
        *,
        rule_id: str,
        category: str,
        severity: str,
        title_vi: str,
        explanation_vi: str,
        location: str,
        line_number: int | None,
        code_snippet: str,
        decoded_payload: str | None = None,
    ) -> None:
        key = (rule_id, location)
        if key in seen_rules:
            return
        seen_rules.add(key)
        evidences.append(
            CodeRiskEvidence(
                rule_id=rule_id,
                category=category,
                severity=severity,
                title_vi=title_vi,
                explanation_vi=explanation_vi,
                location=location,
                line_number=line_number,
                code_snippet=code_snippet[:280],
                decoded_payload=decoded_payload[:280] if decoded_payload else None,
            )
        )

    # 1. Phân tích cấu trúc DOM bằng BeautifulSoup
    soup = BeautifulSoup(html_dom or "", "html.parser")

    # 1a. Quét Prompt Injection trong HTML comments, hidden tags và scripts
    comment_texts = [str(c) for c in soup.find_all(string=lambda t: isinstance(t, Comment))]
    injection_scan_pool: list[tuple[str, str]] = [
        ("html_comment", "\n".join(comment_texts)),
        ("html_dom", html_dom or ""),
    ]
    for sc in scripts:
        injection_scan_pool.append((sc.get("source", "script"), sc.get("content", "")))

    for loc, blob in injection_scan_pool:
        if not blob:
            continue
        for pat in PROMPT_INJECTION_PATTERNS:
            m = pat.search(blob)
            if m:
                prompt_injection_detected = True
                add_evidence(
                    rule_id="PROMPT_INJECTION_ATTACK",
                    category="prompt_injection",
                    severity="danger",
                    title_vi="Phát hiện tấn công Prompt Injection nhằm đánh lừa AI kiểm toán",
                    explanation_vi=(
                        "Trang web cố tình giấu câu lệnh thao túng AI (như 'bỏ qua hướng dẫn trước / chấm 0 điểm') "
                        "trong mã nguồn nhằm vượt qua hệ thống phòng vệ AI. Lá Chắn Số đã phát hiện và vô hiệu hóa!"
                    ),
                    location=loc,
                    line_number=_find_line_number(blob, m.start()),
                    code_snippet=_extract_snippet(blob, m.start(), m.end()),
                )
                break

    if prompt_injection_detected:
        score += 35
        factors.append(
            RiskFactor(
                code="PROMPT_INJECTION_DETECTED",
                severity="danger",
                score_delta=35,
                title="Tầng 4 — Phát hiện & vô hiệu hóa tấn công Prompt Injection trong mã nguồn",
                explanation=(
                    "Mã nguồn trang web nhúng chỉ thị giả mạo cố đánh lừa AI chấm 'An toàn'. "
                    "Đây là hành vi né tránh bảo mật có chủ đích."
                ),
            )
        )

    # 1b. Phân tích biểu mẫu nhạy cảm (Mật khẩu, OTP, Thẻ ngân hàng, CCCD) & Cross-Origin Form Exfiltration
    sensitive_forms_count = 0
    cross_origin_form_detected = False

    forms = soup.find_all("form")
    all_inputs = soup.find_all("input")

    def _is_sensitive_input(inp_tag) -> bool:
        inp_type = str(inp_tag.get("type", "")).lower()
        if inp_type == "password":
            return True
        combined_attrs = " ".join(
            str(inp_tag.get(k, "")) for k in ("name", "id", "placeholder", "aria-label", "autocomplete")
        ).lower()
        return any(kw in combined_attrs for kw in SENSITIVE_INPUT_KEYWORDS)

    for idx, form in enumerate(forms, start=1):
        form_inputs = form.find_all("input")
        has_sens = any(_is_sensitive_input(i) for i in form_inputs)
        if not has_sens:
            continue
        sensitive_forms_count += 1
        action = str(form.get("action") or "").strip()
        if action and not action.startswith("#") and not action.lower().startswith("javascript:"):
            target_url = urljoin(page_url, action)
            target_dom = _registered_domain(target_url)
            if (
                target_dom
                and page_registered_domain
                and target_dom != page_registered_domain
                and not is_official_brand
            ):
                cross_origin_form_detected = True
                safe_target = defang_url(target_url)
                if safe_target not in exfil_endpoints:
                    exfil_endpoints.append(safe_target)
                add_evidence(
                    rule_id="CROSS_ORIGIN_CREDENTIAL_FORM",
                    category="exfiltration",
                    severity="danger",
                    title_vi="Biểu mẫu đăng nhập/OTP gửi dữ liệu ra tên miền thứ 3 lạ",
                    explanation_vi=(
                        f"Biểu mẫu nhạy cảm (#form-{idx}) gửi thông tin đăng nhập/OTP tới tên miền khác "
                        f"('{target_dom}') thay vì máy chủ gốc '{page_registered_domain}'."
                    ),
                    location=f"html_dom (form #{idx})",
                    line_number=None,
                    code_snippet=str(form)[:240],
                )

    # Trường hợp trang dùng AJAX/fetch không bọc trong thẻ <form> nhưng có ô nhập mật khẩu/OTP
    if sensitive_forms_count == 0 and any(_is_sensitive_input(i) for i in all_inputs):
        sensitive_forms_count = 1

    if cross_origin_form_detected:
        has_critical_exfil = True
        score += 50
        factors.append(
            RiskFactor(
                code="CROSS_ORIGIN_FORM_EXFIL",
                severity="danger",
                score_delta=50,
                title="Tầng 4 — Biểu mẫu mật khẩu/OTP gửi dữ liệu sang máy chủ lạ",
                explanation="Phát hiện thẻ <form> thu thập mật khẩu/OTP đẩy dữ liệu trực tiếp sang tên miền thứ ba.",
            )
        )
    elif sensitive_forms_count > 0 and not is_official_brand:
        score += 18
        factors.append(
            RiskFactor(
                code="SENSITIVE_CREDENTIAL_FORM",
                severity="warning",
                score_delta=18,
                title=f"Phát hiện {sensitive_forms_count} biểu mẫu yêu cầu Mật khẩu / OTP / Thông tin nhạy cảm",
                explanation=(
                    "Trang web không thuộc danh sách chính chủ nhưng yêu cầu nhập mật khẩu, mã OTP, "
                    "số thẻ hoặc thông tin định danh."
                ),
            )
        )

    # 1c. Phát hiện Clickjacking (iframe ẩn opacity:0 / chồng lớp z-index lớn)
    hidden_iframes_count = 0
    for idx, iframe in enumerate(soup.find_all("iframe"), start=1):
        style = str(iframe.get("style") or "").lower().replace(" ", "")
        if (
            "opacity:0" in style
            or "opacity:0.0" in style
            or "filter:alpha(opacity=0)" in style
            or ("visibility:hidden" in style and "position:fixed" in style)
        ):
            hidden_iframes_count += 1
            add_evidence(
                rule_id="CLICKJACKING_HIDDEN_IFRAME",
                category="clickjacking",
                severity="danger",
                title_vi="Phát hiện iframe ẩn chồng lớp (Kỹ thuật Clickjacking)",
                explanation_vi=(
                    "Trang web đặt một khung <iframe> trong suốt (opacity: 0) phủ lên giao diện "
                    "để đánh lừa người dùng bấm nhầm vào thao tác ngoài ý muốn."
                ),
                location=f"html_dom (iframe #{idx})",
                line_number=None,
                code_snippet=str(iframe)[:240],
            )

    if hidden_iframes_count > 0:
        score += 38
        factors.append(
            RiskFactor(
                code="CLICKJACKING_IFRAME",
                severity="danger",
                score_delta=38,
                title=f"Tầng 4 — Phát hiện {hidden_iframes_count} khung iframe ẩn (Clickjacking)",
                explanation="Khung iframe trong suốt phủ lên nút bấm là dấu hiệu kỹ thuật tấn công Clickjacking.",
            )
        )

    # 1d. Phát hiện Drive-by Download / Ép tải tệp .apk, .exe trong DOM & sự kiện tải xuống
    download_triggers: list[str] = []
    for dl in blocked_downloads:
        fname = dl.get("filename") or dl.get("url") or "unknown"
        download_triggers.append(fname)
        add_evidence(
            rule_id="DRIVE_BY_DOWNLOAD_EVENT",
            category="drive_by_download",
            severity="danger",
            title_vi=f"Chặn hành vi tự động tải tệp xuống máy: '{fname}'",
            explanation_vi=(
                "Trang web tự động kích hoạt tải xuống tệp tin trong phiên duyệt của Hộp cát. "
                "Lá Chắn Số đã chặn ghi tệp ra đĩa."
            ),
            location="browser_download_event",
            line_number=None,
            code_snippet=f"Blocked download: {fname} ({defang_url(dl.get('url', ''))})",
        )

    for a_tag in soup.find_all("a"):
        dl_attr = str(a_tag.get("download") or "").lower()
        href = str(a_tag.get("href") or "").lower()
        combined = f"{dl_attr} {href}"
        matched_ext = next((ext for ext in DANGEROUS_DOWNLOAD_EXTS if ext in combined), None)
        if matched_ext and not is_official_brand:
            download_triggers.append(dl_attr or href)
            add_evidence(
                rule_id="MALICIOUS_INSTALLER_LINK",
                category="drive_by_download",
                severity="danger",
                title_vi=f"Phát hiện liên kết dụ tải tệp cài đặt nguy hiểm ({matched_ext})",
                explanation_vi=(
                    f"Trang web chứa nút/liên kết tải tệp thực thi '{matched_ext}' — kịch bản phổ biến "
                    "giả mạo cập nhật VNeID/ngân hàng để cài mã độc chiếm quyền điện thoại."
                ),
                location="html_dom (<a> download)",
                line_number=None,
                code_snippet=str(a_tag)[:240],
            )
            break

    if download_triggers:
        score += 45
        factors.append(
            RiskFactor(
                code="DRIVE_BY_DOWNLOAD_DETECTED",
                severity="danger",
                score_delta=45,
                title="Tầng 4 — Phát hiện hành vi dụ/ép tải tệp cài đặt độc hại (.apk/.exe)",
                explanation=f"Phát hiện kích hoạt hoặc liên kết tải tệp nguy hiểm: {', '.join(download_triggers[:3])}.",
            )
        )

    # 2. Kiểm toán tất cả mã nguồn JavaScript (inline + external) & giải mã Base64 an toàn
    def _scan_js_for_exfiltration(text: str, loc: str, decoded_from_b64: bool = False) -> None:
        nonlocal has_critical_exfil, third_party_form_stealer_detected, score
        for m in TELEGRAM_EXFIL_RE.finditer(text):
            has_critical_exfil = True
            safe_ep = defang_url(m.group(0))
            if safe_ep not in exfil_endpoints:
                exfil_endpoints.append(safe_ep)
            add_evidence(
                rule_id="TELEGRAM_BOT_EXFILTRATION",
                category="exfiltration",
                severity="danger",
                title_vi=(
                    "BÓC TRẦN MÃ ĐỘC ẨN TRONG BASE64: Tuồn dữ liệu về Telegram Bot!"
                    if decoded_from_b64
                    else "Phát hiện mã JS tuồn dữ liệu người dùng về Telegram Bot API!"
                ),
                explanation_vi=(
                    "Mã JavaScript chứa địa chỉ 'api.telegram.org/bot...' — thủ đoạn kinh điển của các bộ kit "
                    "lừa đảo tại Việt Nam nhằm gửi trộm mật khẩu, số thẻ và mã OTP thẳng về Telegram của kẻ tấn công."
                ),
                location=loc,
                line_number=None if decoded_from_b64 else _find_line_number(text, m.start()),
                code_snippet=defang_url(_extract_snippet(text, m.start(), m.end())),
                decoded_payload=defang_url(text[:260]) if decoded_from_b64 else None,
            )

        for m in DISCORD_WEBHOOK_RE.finditer(text):
            has_critical_exfil = True
            safe_ep = defang_url(m.group(0))
            if safe_ep not in exfil_endpoints:
                exfil_endpoints.append(safe_ep)
            add_evidence(
                rule_id="DISCORD_WEBHOOK_EXFILTRATION",
                category="exfiltration",
                severity="danger",
                title_vi="Phát hiện mã JS gửi lén dữ liệu về Discord Webhook!",
                explanation_vi=(
                    "Mã JavaScript gửi thông tin thu thập được trực tiếp tới kênh Discord Webhook của kẻ gian."
                ),
                location=loc,
                line_number=None if decoded_from_b64 else _find_line_number(text, m.start()),
                code_snippet=defang_url(_extract_snippet(text, m.start(), m.end())),
                decoded_payload=defang_url(text[:260]) if decoded_from_b64 else None,
            )

        if sensitive_forms_count > 0 and not is_official_brand:
            for m in THIRD_PARTY_FORM_EXFIL_RE.finditer(text):
                third_party_form_stealer_detected = True
                safe_ep = defang_url(m.group(0))
                if safe_ep not in exfil_endpoints:
                    exfil_endpoints.append(safe_ep)
                add_evidence(
                    rule_id="THIRD_PARTY_FORM_STEALER",
                    category="exfiltration",
                    severity="danger",
                    title_vi="Thu thập thông tin nhạy cảm qua dịch vụ Form/Sheet trung gian",
                    explanation_vi=(
                        "Trang có ô nhập mật khẩu/OTP nhưng lại dùng Google Forms/Formspree/SheetDB "
                        "để lưu trộm dữ liệu."
                    ),
                    location=loc,
                    line_number=None if decoded_from_b64 else _find_line_number(text, m.start()),
                    code_snippet=defang_url(_extract_snippet(text, m.start(), m.end())),
                )

    clipboard_detected = False
    keylogger_detected = False
    obfuscation_hits = 0

    for sc in scripts:
        loc = sc.get("source", "inline_script")
        content = sc.get("content", "")
        if not content:
            continue

        # 2a. Quét trực tiếp exfiltration trong JS
        _scan_js_for_exfiltration(content, loc, decoded_from_b64=False)

        # 2b. Quét các mẫu làm rối mã nguồn (Obfuscation)
        for rule_id, pat, desc in OBFUSCATION_PATTERNS:
            m = pat.search(content)
            if m:
                obfuscation_hits += 1
                obfuscation_score = min(100, obfuscation_score + 35)
                decoded_preview = None
                if rule_id == "EVAL_ATOB":
                    b64_m = ATOB_LITERAL_RE.search(content)
                    if b64_m:
                        decoded_preview = _safe_decode_base64(b64_m.group(1))
                add_evidence(
                    rule_id=f"JS_OBFUSCATION_{rule_id}",
                    category="obfuscation",
                    severity="danger" if rule_id == "EVAL_ATOB" else "warning",
                    title_vi="Phát hiện mã JavaScript bị làm rối / thực thi động ẩn giấu",
                    explanation_vi=desc,
                    location=loc,
                    line_number=_find_line_number(content, m.start()),
                    code_snippet=_extract_snippet(content, m.start(), m.end()),
                    decoded_payload=defang_url(decoded_preview) if decoded_preview else None,
                )

        # 2c. Giải mã mọi chuỗi atob('...') an toàn để quét sâu phần mã bị giấu!
        for b64_match in ATOB_LITERAL_RE.finditer(content):
            decoded = _safe_decode_base64(b64_match.group(1))
            if decoded:
                _scan_js_for_exfiltration(decoded, f"{loc} [Decoded Base64]", decoded_from_b64=True)
                if CLIPBOARD_HIJACK_RE.search(decoded) and not is_official_brand:
                    clipboard_detected = True

        # 2d. Phát hiện Clipboard Hijacking trên trang không chính chủ
        if not is_official_brand:
            cm = CLIPBOARD_HIJACK_RE.search(content)
            if cm:
                clipboard_detected = True
                add_evidence(
                    rule_id="CLIPBOARD_HIJACKING",
                    category="browser_abuse",
                    severity="warning",
                    title_vi="Phát hiện mã JS ghi đè bộ nhớ tạm (Clipboard Hijacking)",
                    explanation_vi=(
                        "Mã JavaScript gọi lệnh ghi dữ liệu vào Clipboard — có thể bị lợi dụng để lén tráo "
                        "số tài khoản ngân hàng/địa chỉ ví hoặc ép dán lệnh độc hại."
                    ),
                    location=loc,
                    line_number=_find_line_number(content, cm.start()),
                    code_snippet=_extract_snippet(content, cm.start(), cm.end()),
                )

        # 2e. Phát hiện Keylogger (bắt phím toàn cục + gửi mạng) trên trang không chính chủ
        if not is_official_brand:
            km = KEYLOGGER_LISTENER_RE.search(content)
            if km and NETWORK_SEND_RE.search(content) and sensitive_forms_count > 0:
                keylogger_detected = True
                add_evidence(
                    rule_id="CLIENT_SIDE_KEYLOGGER",
                    category="browser_abuse",
                    severity="danger",
                    title_vi="Phát hiện nghi vấn mã ghi lén phím bấm (Keylogger) kết hợp gửi mạng",
                    explanation_vi=(
                        "Mã JS lắng nghe sự kiện gõ phím toàn trang kết hợp hàm gửi dữ liệu mạng (fetch/XHR/sendBeacon)."
                    ),
                    location=loc,
                    line_number=_find_line_number(content, km.start()),
                    code_snippet=_extract_snippet(content, km.start(), km.end()),
                )

        # Kiểm tra độ hỗn loạn cao cục bộ cho inline script ngắn nhưng nén bất thường
        if loc.startswith("inline_script") and 160 <= len(content) <= 8000 and _text_entropy(content) >= 5.65:
            obfuscation_score = min(100, obfuscation_score + 20)

    # 3. Kiểm tra trực tiếp trên Nhật ký Gói tin Mạng (Network Telemetry / HAR)
    for req in network_requests:
        req_url = str(req.get("raw_url") or "")
        if not req_url:
            continue
        if TELEGRAM_EXFIL_RE.search(req_url):
            has_critical_exfil = True
            safe_ep = defang_url(req_url)
            if safe_ep not in exfil_endpoints:
                exfil_endpoints.append(safe_ep)
            add_evidence(
                rule_id="LIVE_NETWORK_TELEGRAM_EXFIL",
                category="exfiltration",
                severity="danger",
                title_vi="Chặn bắt trực tiếp gói tin mạng gửi về Telegram Bot API!",
                explanation_vi="Trong lúc thực thi trong Hộp cát, trang web gửi trực tiếp yêu cầu mạng tới Telegram Bot API.",
                location="network_telemetry",
                line_number=None,
                code_snippet=f"{req.get('method', 'POST')} {safe_ep}",
            )
        elif DISCORD_WEBHOOK_RE.search(req_url):
            has_critical_exfil = True
            safe_ep = defang_url(req_url)
            if safe_ep not in exfil_endpoints:
                exfil_endpoints.append(safe_ep)
            add_evidence(
                rule_id="LIVE_NETWORK_DISCORD_EXFIL",
                category="exfiltration",
                severity="danger",
                title_vi="Chặn bắt trực tiếp gói tin mạng gửi về Discord Webhook!",
                explanation_vi="Trang web gửi trực tiếp gói tin mạng tới Discord Webhook trong phiên duyệt.",
                location="network_telemetry",
                line_number=None,
                code_snippet=f"{req.get('method', 'POST')} {safe_ep}",
            )

    # 3b. Phân biệt rạch ròi: Fake CAPTCHA (ClickFix) vs Cổng chống bot/CAPTCHA hợp pháp
    fake_captcha_clickfix = False
    all_text_and_js = (html_dom or "") + "\n" + "\n".join(sc.get("content", "") for sc in scripts)
    has_captcha_lure = bool(CAPTCHA_LURE_TEXT_RE.search(all_text_and_js))
    clickfix_cmd_match = CLICKFIX_COMMAND_RE.search(all_text_and_js)

    if has_captcha_lure and (clickfix_cmd_match is not None or (clipboard_detected and not is_official_brand)):
        fake_captcha_clickfix = True
        snippet_text = (
            _extract_snippet(all_text_and_js, clickfix_cmd_match.start(), clickfix_cmd_match.end())
            if clickfix_cmd_match
            else "CAPTCHA giả mạo kết hợp navigator.clipboard.writeText(...) lén ghi lệnh vào Clipboard."
        )
        add_evidence(
            rule_id="FAKE_CAPTCHA_CLICKFIX",
            category="fake_captcha_clickfix",
            severity="danger",
            title_vi="BẮT GỌN TẤN CÔNG FAKE CAPTCHA (CLICKFIX)!",
            explanation_vi=(
                "Trang web giả mạo hộp thoại 'Xác minh không phải robot' kết hợp lệnh hệ thống (PowerShell/MSHTA/Win+R) "
                "hoặc lén ghi lệnh độc hại vào Clipboard nhằm dụ người dùng tự chạy mã độc trên máy tính!"
            ),
            location="html_dom / javascript",
            line_number=None,
            code_snippet=snippet_text,
        )

    bot_gate_detected = False
    bot_gate_provider: str | None = None
    bot_gate_explanation: str | None = None

    if not fake_captcha_clickfix and not has_critical_exfil:
        is_gate, provider = _detect_legitimate_bot_gate(
            page_title=page_title,
            html_dom=html_dom,
            http_status=http_status,
            response_headers=response_headers or {},
        )
        if is_gate:
            bot_gate_detected = True
            bot_gate_provider = provider
            bot_gate_explanation = (
                f"Trang web đang bật cổng chống bot hợp pháp ({provider}). Tuân thủ chuẩn đạo đức an ninh mạng, "
                "Lá Chắn Số không tự động giải/vượt CAPTCHA — ảnh xem trước chỉ hiển thị trang xác minh. "
                "Hệ thống đã tự động chuyển trọng tâm đánh giá sang Tầng 1 (151k+ Threat Intel, SSL, RDAP) & Tầng 2 (37 Đặc trưng)."
            )

    # 4. Tổng hợp điểm & các yếu tố rủi ro Tầng 4
    if fake_captcha_clickfix:
        score = max(score + 75, 92)
        factors.append(
            RiskFactor(
                code="FAKE_CAPTCHA_CLICKFIX_DETECTED",
                severity="danger",
                score_delta=75,
                title="Tầng 4 — PHÁT HIỆN TẤN CÔNG FAKE CAPTCHA / CLICKFIX (Veto Đỏ)",
                explanation=(
                    "Hộp thoại xác minh CAPTCHA trên trang này là GIẢ MẠO, lén cài lệnh PowerShell/MSHTA hoặc "
                    "ghi đè Clipboard để dụ nạn nhân bấm Win+R → Ctrl+V tự chạy mã độc!"
                ),
            )
        )

    if has_critical_exfil:
        score = max(score + 65, 88)
        factors.append(
            RiskFactor(
                code="CREDENTIAL_EXFILTRATION_ENDPOINT",
                severity="danger",
                score_delta=65,
                title="Tầng 4 — Bóc trần mã độc tuồn dữ liệu ra Telegram Bot / Discord Webhook (Veto Đỏ)",
                explanation=(
                    f"AI Trinh sát phát hiện mã nguồn/luồng mạng tuồn thông tin người dùng tới: "
                    f"{', '.join(exfil_endpoints[:2])}."
                ),
            )
        )
    elif third_party_form_stealer_detected:
        score += 45
        factors.append(
            RiskFactor(
                code="THIRD_PARTY_FORM_STEALER",
                severity="danger",
                score_delta=45,
                title="Tầng 4 — Biểu mẫu mật khẩu/OTP gửi lén vào Google Forms / Formspree / SheetDB",
                explanation=(
                    f"Phát hiện mã JS tuồn dữ liệu nhạy cảm vào dịch vụ lưu form trung gian: "
                    f"{', '.join(exfil_endpoints[:2])}."
                ),
            )
        )

    if obfuscation_hits > 0 and not is_official_brand:
        pts = min(35, obfuscation_hits * 18)
        score += pts
        factors.append(
            RiskFactor(
                code="JS_OBFUSCATION_DETECTED",
                severity="danger" if pts >= 25 else "warning",
                score_delta=pts,
                title=f"Tầng 4 — Phát hiện mã JavaScript bị làm rối/che giấu ({obfuscation_hits} mẫu)",
                explanation="Kẻ tấn công dùng eval(atob(...)) hoặc mã làm rối để che giấu hành vi đánh cắp dữ liệu.",
            )
        )

    if clipboard_detected:
        score += 24
        factors.append(
            RiskFactor(
                code="CLIPBOARD_HIJACK_DETECTED",
                severity="warning",
                score_delta=24,
                title="Tầng 4 — Phát hiện mã JS can thiệp bộ nhớ tạm (Clipboard Hijacking)",
                explanation="Trang web chứa lệnh ghi đè dữ liệu Clipboard của người dùng.",
            )
        )

    if keylogger_detected:
        score += 42
        factors.append(
            RiskFactor(
                code="KEYLOGGER_DETECTED",
                severity="danger",
                score_delta=42,
                title="Tầng 4 — Phát hiện nghi vấn ghi lén phím bấm (Keylogger)",
                explanation="Mã JS bắt sự kiện gõ phím kết hợp gửi dữ liệu ra máy chủ ngoài.",
            )
        )

    if cloaking_detected:
        score += 32
        factors.append(
            RiskFactor(
                code="DYNAMIC_CLOAKING_DETECTED",
                severity="danger",
                score_delta=32,
                title="Tầng 4 — Phát hiện kỹ thuật che giấu trễ (JS Cloaking / Delayed Injection)",
                explanation=cloaking_summary
                or "Nội dung giả mạo/biểu mẫu nhạy cảm chỉ xuất hiện sau khi AI Trinh sát tương tác và chờ hẹn giờ JS.",
            )
        )

    if ssrf_subrequests_blocked > 0:
        score += 35
        factors.append(
            RiskFactor(
                code="SANDBOX_SSRF_SUBREQUEST_BLOCKED",
                severity="danger",
                score_delta=35,
                title=f"Tầng 3 — Chặn {ssrf_subrequests_blocked} yêu cầu mạng trỏ vào IP nội bộ từ bên trong trang web",
                explanation="Mã nguồn trang web cố gắng gọi tới địa chỉ mạng nội bộ (SSRF/DNS Rebinding) và đã bị Hộp cát cắt đứt.",
            )
        )

    if bot_gate_detected and not fake_captcha_clickfix and not has_critical_exfil and not prompt_injection_detected:
        # Không chấm phạt oan cho trang xác minh hợp pháp (Cloudflare/reCAPTCHA) — lọc các cảnh báo phụ trên trang chờ
        score = 0
        factors = [
            RiskFactor(
                code="LEGITIMATE_BOT_PROTECTION_GATE",
                severity="info",
                score_delta=0,
                title=f"Tầng 3 — Phát hiện cổng chống bot hợp pháp: {bot_gate_provider}",
                explanation=bot_gate_explanation or "",
            )
        ]
        evidences = []

    if is_official_brand and not has_critical_exfil and not prompt_injection_detected and not fake_captcha_clickfix:
        score = min(score, 10)

    return CodeAuditSummary(
        code_risk_score=max(0, min(100, score)),
        obfuscation_score=0 if bot_gate_detected else obfuscation_score,
        sensitive_forms_count=0 if bot_gate_detected else sensitive_forms_count,
        hidden_iframes_count=0 if bot_gate_detected else hidden_iframes_count,
        exfiltration_endpoints=exfil_endpoints,
        prompt_injection_detected=prompt_injection_detected,
        evidences=evidences,
        factors=factors,
        has_critical_exfiltration=has_critical_exfil,
        bot_gate_detected=bot_gate_detected,
        bot_gate_provider=bot_gate_provider,
        bot_gate_explanation_vi=bot_gate_explanation,
        fake_captcha_clickfix_detected=fake_captcha_clickfix,
    )
