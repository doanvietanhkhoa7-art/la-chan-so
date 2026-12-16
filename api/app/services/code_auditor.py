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
from app.models.schemas import (
    CodeRiskEvidence,
    PhishingKitMatchInfo,
    RiskFactor,
    SensitiveFormAudit,
    ThirdPartyScriptEntry,
)
from app.services.dga_detector import extract_third_party_script_map
from app.services.js_deobfuscator import analyze_js_syntax, deobfuscate_js_static
from app.services.phishing_kit_simhash import match_phishing_kit_simhash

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

# Cấp 24 — Browser-in-the-Browser (BitB): URL đăng nhập chính thống bị vẽ giả trong DOM
BITB_FAKE_ADDRESS_RE = re.compile(
    r"https?://(?:accounts\.google\.com|www\.facebook\.com/login|m\.facebook\.com/login|"
    r"login\.microsoftonline\.com|appleid\.apple\.com|id\.apple\.com|github\.com/login|"
    r"vcbdigibank\.vietcombank\.com\.vn|online\.mbbank\.com\.vn|smartbanking\.bidv\.com\.vn|"
    r"ebank\.tpb\.vn|online\.techcombank\.com\.vn)[^\s\"'<>]{0,120}",
    re.IGNORECASE,
)
BITB_CHROME_CUE_RE = re.compile(
    r"(?:title[-_]?bar|address[-_]?bar|url[-_]?bar|browser[-_]?bar|window[-_]?controls|"
    r"fake[-_]?url|bitb|window[-_]?title|chrome[-_]?window|popup[-_]?header)",
    re.IGNORECASE,
)

# Cấp 25 — Web3 & Crypto Drainer
WEB3_DRAINER_JS_RE = re.compile(
    r"\b(?:setApprovalForAll|eth_sign|increaseAllowance|permit2)\b|"
    r"(?:\beth_signTypedData(?:_v4)?\b.{0,220}(?:spender|permit|seaport|claim|airdrop|drain))",
    re.IGNORECASE | re.DOTALL,
)
SEED_PHRASE_LURE_RE = re.compile(
    r"(?:(?:12|24)\s*(?:word|words|từ|tu)\s*(?:seed|recovery|mnemonic|khôi\s*phục|khoi\s*phuc)|"
    r"secret\s+recovery\s+phrase|enter\s+(?:your\s+)?(?:seed|recovery|mnemonic)\s+phrase|"
    r"nhập\s+(?:12|24)\s+từ\s+khôi\s+phục|cụm\s+từ\s+khôi\s+phục\s+ví|private\s+key\s+(?:import|recover|nhập))",
    re.IGNORECASE,
)

# Cấp 26 — Dark Patterns & Đòi quyền trình duyệt bất thường
DARK_URGENCY_TEXT_RE = re.compile(
    r"(?:tài\s+khoản.{0,35}(?:sẽ\s+bị\s+khóa|bị\s+đình\s+chỉ|khóa\s+vĩnh\s+viễn)|"
    r"account\s+will\s+be\s+(?:locked|suspended|terminated)|"
    r"chỉ\s+còn\s+\d+\s*(?:phút|giây|suất|lượt)|hết\s+hạn\s+(?:sau|trong)\s+\d+|"
    r"khẩn\s+cấp.{0,30}(?:xác\s+minh|cập\s+nhật)|limited\s+time\s+only)",
    re.IGNORECASE,
)
DARK_TIMER_CUE_RE = re.compile(
    r"(?:setInterval\s*\(|countdown|timer|\b0?\d:\d{2}\b|\d+\s*(?:phút|giây|seconds|minutes)\s*(?:còn\s*lại|left))",
    re.IGNORECASE,
)
DARK_PRIZE_COERCION_RE = re.compile(
    r"(?:chúc\s+mừng\s+bạn\s+đã\s+trúng|trúng\s+thưởng\s+\d+|nhận\s+ngay\s+\d+\s*(?:triệu|tr|usd|usdt)|"
    r"claim\s+your\s+(?:prize|reward|airdrop)\s+now)",
    re.IGNORECASE,
)
DARK_AUTORENEW_RE = re.compile(
    r"(?:tự\s+động\s+gia\s+hạn|auto[\s-]*renew|recurring\s+(?:charge|billing)|trừ\s+tiền\s+định\s+kỳ)",
    re.IGNORECASE,
)

PERMISSION_ABUSE_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "PERM_NOTIFICATION_SPAM",
        re.compile(r"Notification\s*\.\s*requestPermission\s*\(", re.IGNORECASE),
        "Đòi bật quyền Thông báo đẩy (Notification Push — thường dùng gửi quảng cáo/tin giả)",
    ),
    (
        "PERM_CAMERA_MIC",
        re.compile(r"navigator\s*\.\s*mediaDevices\s*\.\s*getUserMedia\s*\(", re.IGNORECASE),
        "Đòi quyền mở Camera / Micro trực tiếp trên trang web lạ",
    ),
    (
        "PERM_GEOLOCATION",
        re.compile(r"navigator\s*\.\s*geolocation\s*\.\s*(?:getCurrentPosition|watchPosition)\s*\(", re.IGNORECASE),
        "Đòi quyền đọc tọa độ vị trí GPS (Geolocation)",
    ),
    (
        "PERM_CLIPBOARD_READ",
        re.compile(r"navigator\s*\.\s*clipboard\s*\.\s*readText\s*\(", re.IGNORECASE),
        "Đòi quyền đọc trộm dữ liệu trong bộ nhớ tạm (Clipboard Read)",
    ),
]

# Phân loại trường nhạy cảm cho Cấp 27 (Kiểm toán biểu mẫu)
SENSITIVE_FIELD_GROUPS: list[tuple[str, tuple[str, ...]]] = [
    ("Mật khẩu", ("password", "matkhau", "mat_khau", "passcode", "passwd", "pwd")),
    ("Mã OTP / SmartOTP", ("otp", "smartotp", "smart_otp", "ma_xac_nhan", "maxacnhan", "pin")),
    ("Số thẻ ngân hàng / CVV", ("cardnumber", "card_number", "sothe", "so_the", "cvv", "cvc", "card")),
    ("CCCD / CMND / Số tài khoản", ("cccd", "cmnd", "stk", "sotaikhoan", "so_tai_khoan", "taikhoan")),
    ("Cụm từ khôi phục ví (Seed Phrase)", ("seed", "mnemonic", "recovery", "phrase", "private_key", "privatekey")),
]


def _refang_url(url: str) -> str:
    if not url:
        return ""
    return (
        url.replace("hxxps://", "https://")
        .replace("hxxp://", "http://")
        .replace("[.]", ".")
    )


def _detect_legitimate_bot_gate(
    *,
    page_title: str,
    html_dom: str,
    http_status: int | None,
    response_headers: dict[str, str],
    soup: BeautifulSoup | None = None,
) -> tuple[bool, str | None]:
    """
    Nhận diện trang web đang hiển thị màn hình xác minh chống bot hợp pháp (Cloudflare Turnstile,
    reCAPTCHA, hCaptcha, Akamai, DataDome, AWS WAF) thay vì giao diện chính.
    Chống bypass P0-2:
    - Bỏ qua hoàn toàn HTML comment (`<!-- cloudflare ray id: ... -->`) bằng cách chỉ kiểm trên văn bản hiển thị & `<script src>`.
    - Nếu trang chứa ô nhập mật khẩu/OTP/thẻ/CCCD thì KHÔNG BAO GIỜ coi là cổng chờ chống bot hợp pháp!
    - Yêu cầu tín hiệu trang chờ trung gian thực sự (`http_status in (403, 429, 503)`, header `cf-mitigated=challenge`,
      hoặc tiêu đề/DOM challenge ngắn sạch không có biểu mẫu nhạy cảm).
    """
    title_l = (page_title or "").strip().lower()
    headers_l = {str(k).lower(): str(v).lower() for k, v in (response_headers or {}).items()}
    raw_len = len(html_dom or "")

    parsed_soup = soup if soup is not None else BeautifulSoup(html_dom or "", "html.parser")
    # Loại trừ tuyệt đối các trang có ô nhập mật khẩu/OTP/CCCD (trang phishing nhúng Turnstile widget!)
    for inp in parsed_soup.find_all("input"):
        itype = str(inp.get("type", "")).lower()
        if itype == "password":
            return False, None
        attrs = " ".join(
            str(inp.get(k, "")) for k in ("name", "id", "placeholder", "aria-label", "autocomplete")
        ).lower()
        if any(kw in attrs for kw in SENSITIVE_INPUT_KEYWORDS):
            return False, None

    # Văn bản hiển thị đã loại bỏ HTML comments và <script>/<style>
    visible_parts: list[str] = []
    for node in parsed_soup.find_all(string=True):
        if isinstance(node, Comment):
            continue
        parent_name = (node.parent.name or "").lower() if node.parent else ""
        if parent_name in ("script", "style", "noscript"):
            continue
        txt = str(node).strip()
        if txt:
            visible_parts.append(txt)
    visible_text_l = " ".join(visible_parts).lower()

    script_srcs_l = [
        str(sc.get("src") or "").lower()
        for sc in parsed_soup.find_all("script")
        if sc.get("src")
    ]
    has_challenge_status = http_status in (403, 429, 503)
    is_short_interstitial = raw_len < 24_000 and len(visible_text_l) < 2500

    # 1. Cloudflare Challenge / Turnstile (Interstitial thực thụ)
    if headers_l.get("cf-mitigated") == "challenge":
        return True, "Cloudflare (Turnstile / Bot Protection)"

    if (has_challenge_status or is_short_interstitial) and any(t in title_l for t in CLOUDFLARE_TITLES):
        return True, "Cloudflare (Turnstile / Bot Protection)"

    if (has_challenge_status or is_short_interstitial) and "cloudflare" in visible_text_l:
        has_cf_script = any("challenges.cloudflare.com" in s for s in script_srcs_l)
        has_cf_dom_id = (
            parsed_soup.find(id="cf-browser-verification") is not None
            or parsed_soup.find(id="challenge-running") is not None
            or parsed_soup.find(id="challenge-stage") is not None
        )
        has_cf_ray_challenge = "ray id:" in visible_text_l and (
            "thực hiện xác minh bảo mật" in visible_text_l
            or "verify you are human" in visible_text_l
            or "checking your browser" in visible_text_l
            or "checking if the site connection is secure" in visible_text_l
        )
        if has_cf_script or has_cf_dom_id or has_cf_ray_challenge:
            return True, "Cloudflare (Turnstile / Bot Protection)"

    # 2. DataDome / PerimeterX / Akamai / AWS WAF
    if "x-datadome" in headers_l or (
        (has_challenge_status or is_short_interstitial)
        and any("geo.captcha-delivery.com" in s for s in script_srcs_l)
    ):
        return True, "DataDome Bot Protection"
    if (has_challenge_status or is_short_interstitial) and (
        parsed_soup.find(id="px-captcha") is not None
        or any("perimeterx" in s for s in script_srcs_l)
    ):
        return True, "PerimeterX / HUMAN Bot Protection"
    if (has_challenge_status or is_short_interstitial) and (
        any("awswaf" in s for s in script_srcs_l)
        or (parsed_soup.find(id="captcha-container") is not None and "awswaf" in visible_text_l)
    ):
        return True, "AWS WAF CAPTCHA"

    # 3. Interstitial reCAPTCHA / hCaptcha (HTTP 403/429/503 hoặc trang chờ ngắn chỉ chứa widget xác minh)
    if has_challenge_status or raw_len < 18_000:
        if any("www.google.com/recaptcha" in s for s in script_srcs_l) and (
            "verify you are human" in visible_text_l
            or "unusual traffic" in visible_text_l
            or "robot" in visible_text_l
        ):
            return True, "Google reCAPTCHA"
        if any("js.hcaptcha.com" in s for s in script_srcs_l) and (
            parsed_soup.find(class_=re.compile(r"h-captcha", re.IGNORECASE)) is not None
            or "verify" in visible_text_l
        ):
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
    # Cấp 21–27 & Cấp 30B
    deobfuscation_layers: int = 0
    deobfuscation_techniques: list[str] = None  # type: ignore[assignment]
    syntax_evasion_calls: list[str] = None  # type: ignore[assignment]
    comments_stripped_count: int = 0
    phishing_kit_match: PhishingKitMatchInfo | None = None
    bitb_detected: bool = False
    web3_drainer_detected: bool = False
    dark_patterns: list[str] = None  # type: ignore[assignment]
    permission_abuses: list[str] = None  # type: ignore[assignment]
    sensitive_forms_audit: list[SensitiveFormAudit] = None  # type: ignore[assignment]
    form_audit_summary_vi: str | None = None
    third_party_scripts: list[ThirdPartyScriptEntry] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.deobfuscation_techniques is None:
            self.deobfuscation_techniques = []
        if self.syntax_evasion_calls is None:
            self.syntax_evasion_calls = []
        if self.dark_patterns is None:
            self.dark_patterns = []
        if self.permission_abuses is None:
            self.permission_abuses = []
        if self.sensitive_forms_audit is None:
            self.sensitive_forms_audit = []
        if self.third_party_scripts is None:
            self.third_party_scripts = []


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
    max_deob_layers = 0
    deob_techniques: list[str] = []
    syntax_evasion_calls: list[str] = []
    total_comments_stripped = 0
    web3_drainer_detected = False
    permission_abuses: list[str] = []
    all_exec_js_blobs: list[str] = []

    for sc in scripts:
        loc = sc.get("source", "inline_script")
        raw_content = sc.get("content", "")
        if not raw_content:
            continue

        # Cấp 22 — Gỡ bỏ hoàn toàn comment JS trước khi quét (tránh báo nhầm từ khóa nằm trong ghi chú!)
        # đồng thời gom nối chuỗi & bắt lời gọi thuộc tính động né bộ lọc (`window['fe'+'tch']`, `(0, eval)`)
        syntax_res = analyze_js_syntax(raw_content)
        total_comments_stripped += syntax_res.comments_stripped_count
        content = syntax_res.executable_code
        if not content.strip():
            continue

        all_exec_js_blobs.append(content)

        if syntax_res.dynamic_evasion_calls and not is_official_brand:
            for call_sig in syntax_res.dynamic_evasion_calls:
                if call_sig not in syntax_evasion_calls:
                    syntax_evasion_calls.append(call_sig)
            obfuscation_hits += 1
            obfuscation_score = min(100, obfuscation_score + 25)
            add_evidence(
                rule_id="JS_SYNTAX_DYNAMIC_EVASION",
                category="obfuscation",
                severity="danger" if syntax_res.indirect_eval_detected else "warning",
                title_vi="Cấp 22 — Phát hiện kỹ thuật gọi hàm động / nối chuỗi né bộ lọc Regex",
                explanation_vi=(
                    f"Mã JS cố tình ghép chuỗi hoặc gọi hàm gián tiếp ({', '.join(syntax_res.dynamic_evasion_calls[:3])}) "
                    "để qua mặt các bộ quét từ khóa đơn giản."
                ),
                location=loc,
                line_number=None,
                code_snippet=content[:240],
            )

        # Cấp 21 — Bộ giải mã tĩnh đa tầng (tối đa 5 tầng, không dùng eval())
        deob_res = deobfuscate_js_static(content, max_depth=5)
        if deob_res.layers_decoded > max_deob_layers:
            max_deob_layers = deob_res.layers_decoded
        for tech in deob_res.techniques_used:
            if tech not in deob_techniques:
                deob_techniques.append(tech)

        deob_code = deob_res.deobfuscated_code
        if deob_res.layers_decoded > 0:
            all_exec_js_blobs.append(deob_code)

        # 2a. Quét trực tiếp exfiltration trên mã thực thi sạch comment (đã gom nối chuỗi Cấp 22)
        _scan_js_for_exfiltration(content, loc, decoded_from_b64=False)

        # Quét sâu mã đã giải mã đa tầng (Cấp 21) để bóc trần Telegram/Discord/ClickFix ẩn qua 2-5 tầng!
        if deob_res.layers_decoded > 0 and deob_code != content:
            _scan_js_for_exfiltration(
                deob_code,
                f"{loc} [Giải mã {deob_res.layers_decoded} tầng]",
                decoded_from_b64=True,
            )
            for payload_item in deob_res.decoded_payloads:
                _scan_js_for_exfiltration(
                    payload_item,
                    f"{loc} [Payload tầng {deob_res.layers_decoded}]",
                    decoded_from_b64=True,
                )
            if CLIPBOARD_HIJACK_RE.search(deob_code) and not is_official_brand:
                clipboard_detected = True

            if deob_res.layers_decoded >= 2 and not is_official_brand:
                obfuscation_hits += 1
                obfuscation_score = min(100, obfuscation_score + min(45, deob_res.layers_decoded * 15))
                first_payload = deob_res.decoded_payloads[-1] if deob_res.decoded_payloads else deob_code[:240]
                add_evidence(
                    rule_id="MULTI_LAYER_JS_DEOBFUSCATED",
                    category="obfuscation",
                    severity="danger",
                    title_vi=f"Cấp 21 — Giải mã tĩnh thành công mã JS làm rối {deob_res.layers_decoded} tầng!",
                    explanation_vi=(
                        f"Kẻ tấn công bọc mã qua {deob_res.layers_decoded} tầng làm rối "
                        f"({', '.join(deob_res.techniques_used[:4])}). Lá Chắn Số đã bóc tách tĩnh an toàn không cần eval()."
                    ),
                    location=loc,
                    line_number=None,
                    code_snippet=raw_content[:240],
                    decoded_payload=defang_url(first_payload[:260]),
                )

        # 2b. Quét các mẫu làm rối mã nguồn (Obfuscation) trên mã sạch comment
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

        # 2c. Giải mã mọi chuỗi atob('...') an toàn (fallback bổ sung cho chuỗi Base64 đơn)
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
            if km and (NETWORK_SEND_RE.search(content) or NETWORK_SEND_RE.search(deob_code)) and sensitive_forms_count > 0:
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

        # 2f. Cấp 25 — Phát hiện mã độc rút ví tiền số Web3 (Crypto Drainer) trong JS sạch/đã giải mã
        if not is_official_brand:
            for js_view in (content, deob_code):
                wm = WEB3_DRAINER_JS_RE.search(js_view)
                if wm:
                    web3_drainer_detected = True
                    add_evidence(
                        rule_id="WEB3_CRYPTO_DRAINER_JS",
                        category="web3_drainer",
                        severity="danger",
                        title_vi="Cấp 25 — Phát hiện mã độc rút ví tiền số (Web3 / Crypto Drainer)!",
                        explanation_vi=(
                            "Mã JavaScript gọi lệnh ký cấp quyền rút toàn bộ tài sản ví Web3 "
                            "(setApprovalForAll / eth_sign / permit2 / increaseAllowance) trên trang không chính chủ."
                        ),
                        location=loc,
                        line_number=_find_line_number(js_view, wm.start()),
                        code_snippet=_extract_snippet(js_view, wm.start(), wm.end()),
                    )
                    break

        # 2g. Cấp 26 — Phát hiện đòi quyền trình duyệt bất thường (Notification / Camera / GPS / Clipboard Read)
        if not is_official_brand:
            for perm_id, perm_pat, perm_label in PERMISSION_ABUSE_PATTERNS:
                pm = perm_pat.search(content) or perm_pat.search(deob_code)
                if pm:
                    if perm_label not in permission_abuses:
                        permission_abuses.append(perm_label)
                    add_evidence(
                        rule_id=perm_id,
                        category="permission_abuse",
                        severity="warning",
                        title_vi=f"Cấp 26 — {perm_label}",
                        explanation_vi=(
                            "Trang web không thuộc danh sách chính chủ nhưng tự động yêu cầu quyền nhạy cảm của trình duyệt."
                        ),
                        location=loc,
                        line_number=None,
                        code_snippet=_extract_snippet(content if perm_pat.search(content) else deob_code, pm.start(), pm.end()),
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
    all_text_and_js = (html_dom or "") + "\n" + "\n".join(all_exec_js_blobs)
    has_captcha_lure = bool(CAPTCHA_LURE_TEXT_RE.search(all_text_and_js))
    clickfix_cmd_match = CLICKFIX_COMMAND_RE.search(all_text_and_js)

    # 3c. Cấp 23 — Dấu vân tay Phishing Kit (64-bit DOM/CSS SimHash)
    kit_res = match_phishing_kit_simhash(html_dom or "")
    phishing_kit_info = PhishingKitMatchInfo(
        simhash_hex=kit_res.simhash_hex,
        matched=kit_res.matched and not is_official_brand,
        kit_id=kit_res.kit_id if (kit_res.matched and not is_official_brand) else None,
        kit_name_vi=kit_res.kit_name_vi if (kit_res.matched and not is_official_brand) else None,
        hamming_distance=kit_res.hamming_distance if (kit_res.matched and not is_official_brand) else None,
        explanation_vi=kit_res.explanation_vi if (kit_res.matched and not is_official_brand) else None,
    )
    if phishing_kit_info.matched:
        add_evidence(
            rule_id="PHISHING_KIT_SIMHASH_MATCH",
            category="phishing_kit",
            severity="danger",
            title_vi=f"Cấp 23 — Khớp dấu vân tay Phishing Kit (SimHash Hamming={phishing_kit_info.hamming_distance})",
            explanation_vi=phishing_kit_info.explanation_vi or "Cấu trúc cây DOM khớp bộ kit lừa đảo đã biết.",
            location="html_dom (64-bit SimHash)",
            line_number=None,
            code_snippet=f"DOM SimHash: 0x{phishing_kit_info.simhash_hex} | Kit: {phishing_kit_info.kit_name_vi}",
        )

    # 3d. Cấp 24 — Bắt cửa sổ đăng nhập giả trong trang (BitB — Browser-in-the-Browser)
    bitb_detected = False
    if not is_official_brand and html_dom:
        # Tìm URL đăng nhập lớn bị vẽ giả thành chữ hiển thị (không phải thẻ <a href> bình thường)
        fake_url_found: str | None = None
        for tag in soup.find_all(["div", "span", "p", "input", "label", "header"]):
            if tag.name == "input":
                txt = str(tag.get("value") or tag.get("placeholder") or "")
            else:
                # Chỉ lấy text ngắn kiểu thanh địa chỉ trình duyệt giả
                txt = tag.get_text(" ", strip=True)
                if len(txt) > 180:
                    continue
            fm = BITB_FAKE_ADDRESS_RE.search(txt)
            if fm:
                shown_dom = _registered_domain(fm.group(0))
                if shown_dom and shown_dom != page_registered_domain:
                    fake_url_found = fm.group(0)
                    break

        has_chrome_cue = bool(BITB_CHROME_CUE_RE.search(html_dom))
        has_window_glyphs = ("🔒" in html_dom or "lock" in html_dom.lower()) and (
            "×" in html_dom or "&times;" in html_dom.lower() or "btn-close" in html_dom.lower()
        )
        if fake_url_found and (has_chrome_cue or (has_window_glyphs and sensitive_forms_count > 0)):
            bitb_detected = True
            add_evidence(
                rule_id="BITB_FAKE_LOGIN_WINDOW",
                category="bitb",
                severity="danger",
                title_vi="Cấp 24 — PHÁT HIỆN CỬA SỔ ĐĂNG NHẬP GIẢ TRONG TRANG (BitB)!",
                explanation_vi=(
                    f"Trang web tự vẽ một thanh địa chỉ giả mạo '{defang_url(fake_url_found)}' ngay bên trong HTML/CSS "
                    f"nhưng thực chất bạn vẫn đang ở tên miền '{page_registered_domain}'!"
                ),
                location="html_dom (BitB Chrome)",
                line_number=None,
                code_snippet=f"Thanh địa chỉ vẽ giả: {defang_url(fake_url_found)}",
            )

    # 3e. Cấp 25 (bổ sung DOM) — Phát hiện biểu mẫu đòi 12/24 từ khôi phục ví (Seed Phrase)
    if not is_official_brand and html_dom:
        visible_text = soup.get_text(" ", strip=True)
        has_text_input = bool(soup.find("textarea") or soup.find("input"))
        sm = SEED_PHRASE_LURE_RE.search(visible_text)
        if sm and has_text_input:
            web3_drainer_detected = True
            add_evidence(
                rule_id="WEB3_SEED_PHRASE_STEALER",
                category="web3_drainer",
                severity="danger",
                title_vi="Cấp 25 — Trang web đòi 12/24 từ khôi phục ví tiền số (Seed Phrase)!",
                explanation_vi=(
                    "Không một ví hay sàn hợp pháp nào yêu cầu nhập 12/24 từ khôi phục (Seed Phrase / Private Key) "
                    "lên trang web lạ — đây là thủ đoạn chiếm đoạt sạch tài sản ví Web3."
                ),
                location="html_dom (Seed Phrase Form)",
                line_number=None,
                code_snippet=_extract_snippet(visible_text, sm.start(), sm.end()),
            )

    # 3f. Cấp 26 — Phát hiện Bẫy tâm lý (Dark Patterns) trên trang không chính chủ
    dark_patterns: list[str] = []
    if not is_official_brand and html_dom:
        vis_txt = soup.get_text(" ", strip=True)
        if DARK_URGENCY_TEXT_RE.search(vis_txt) and DARK_TIMER_CUE_RE.search(all_text_and_js):
            label = "Bẫy đếm ngược khẩn cấp / hù dọa khóa tài khoản (Urgency Scareware)"
            dark_patterns.append(label)
            add_evidence(
                rule_id="DARK_PATTERN_URGENCY_SCARE",
                category="dark_pattern",
                severity="warning",
                title_vi=f"Cấp 26 — {label}",
                explanation_vi=(
                    "Trang web kết hợp thông điệp đe dọa khóa tài khoản với đồng hồ đếm ngược giả để gây hoảng loạn, "
                    "khiến nạn nhân vội vã nhập mật khẩu hoặc OTP mà không kịp kiểm chứng."
                ),
                location="html_dom",
                line_number=None,
                code_snippet=vis_txt[:220],
            )
        if DARK_PRIZE_COERCION_RE.search(vis_txt):
            label = "Bẫy trúng thưởng / nhận quà tiền triệu ép thao tác gấp"
            dark_patterns.append(label)
            add_evidence(
                rule_id="DARK_PATTERN_FAKE_PRIZE",
                category="dark_pattern",
                severity="warning",
                title_vi=f"Cấp 26 — {label}",
                explanation_vi="Trang sử dụng mồi nhử trúng thưởng giá trị lớn để dụ điền thông tin hoặc chuyển phí nhận quà.",
                location="html_dom",
                line_number=None,
                code_snippet=vis_txt[:220],
            )
        if DARK_AUTORENEW_RE.search(vis_txt):
            small_hits = soup.find_all(["small", "sub", "footer"])
            has_fine_print = any(DARK_AUTORENEW_RE.search(el.get_text(" ", strip=True)) for el in small_hits)
            has_prechecked = any(
                inp.get("checked") is not None
                for inp in soup.find_all("input", attrs={"type": "checkbox"})
            )
            if has_fine_print or has_prechecked:
                label = "Điều khoản tự động gia hạn / trừ tiền định kỳ ẩn bằng chữ nhỏ hoặc tick sẵn"
                dark_patterns.append(label)
                add_evidence(
                    rule_id="DARK_PATTERN_HIDDEN_AUTORENEW",
                    category="dark_pattern",
                    severity="warning",
                    title_vi=f"Cấp 26 — {label}",
                    explanation_vi="Phát hiện điều khoản trừ phí định kỳ ẩn trong chữ nhỏ hoặc ô đánh dấu sẵn.",
                    location="html_dom",
                    line_number=None,
                    code_snippet=vis_txt[:220],
                )

    # 3g. Cấp 27 (LÕI THI) — Kiểm toán Biểu mẫu nhạy cảm & Nơi nhận dữ liệu khi bấm Gửi (1 câu tiếng Việt dễ hiểu!)
    def _detect_field_labels(tags_list: list[Any]) -> list[str]:
        found: list[str] = []
        for inp in tags_list:
            itype = str(inp.get("type", "")).lower()
            attrs = " ".join(
                str(inp.get(k, "")) for k in ("name", "id", "placeholder", "aria-label", "autocomplete")
            ).lower()
            if itype == "password" and "Mật khẩu" not in found:
                found.append("Mật khẩu")
            for grp_label, kws in SENSITIVE_FIELD_GROUPS:
                if any(kw in attrs for kw in kws) and grp_label not in found:
                    found.append(grp_label)
        return found

    sensitive_forms_audit: list[SensitiveFormAudit] = []
    js_exfil_kind: str | None = None
    js_exfil_ep: str = ""
    for ep in exfil_endpoints:
        ep_l = ep.lower()
        if "telegram" in ep_l:
            js_exfil_kind = "telegram_bot"
            js_exfil_ep = ep
            break
        if "discord" in ep_l:
            js_exfil_kind = "discord_webhook"
            js_exfil_ep = ep
            break
        if any(k in ep_l for k in ("google", "formspree", "sheetdb", "emailjs")):
            js_exfil_kind = "google_forms"
            js_exfil_ep = ep
            break

    for idx, form in enumerate(forms, start=1):
        form_controls = form.find_all(["input", "textarea"])
        fields_vi = _detect_field_labels(form_controls)
        if not fields_vi:
            continue
        fields_str = ", ".join(fields_vi)
        action = str(form.get("action") or "").strip()
        target_url = ""
        target_dom = page_registered_domain
        is_cross = False
        dest_type: str = "same_origin"
        risk_lv: str = "safe" if is_official_brand else "warning"

        if action and not action.startswith("#") and not action.lower().startswith("javascript:"):
            target_url = urljoin(page_url, action)
            target_dom = _registered_domain(target_url) or page_registered_domain
            if TELEGRAM_EXFIL_RE.search(target_url):
                dest_type = "telegram_bot"
                is_cross = True
                risk_lv = "danger"
            elif DISCORD_WEBHOOK_RE.search(target_url):
                dest_type = "discord_webhook"
                is_cross = True
                risk_lv = "danger"
            elif THIRD_PARTY_FORM_EXFIL_RE.search(target_url):
                dest_type = "google_forms"
                is_cross = True
                risk_lv = "danger"
            elif target_dom and page_registered_domain and target_dom != page_registered_domain and not is_official_brand:
                dest_type = "cross_origin"
                is_cross = True
                risk_lv = "danger"
        else:
            dest_type = "js_handler"

        # Nếu nút Gửi xử lý qua JS hoặc cùng miền nhưng JS lại tuồn dữ liệu ra Telegram/Discord/Google Forms!
        if dest_type in ("same_origin", "js_handler") and js_exfil_kind:
            dest_type = js_exfil_kind
            is_cross = True
            risk_lv = "danger"
            target_url = _refang_url(js_exfil_ep)
            target_dom = _registered_domain(target_url) or target_dom

        if dest_type == "telegram_bot":
            f_sum = (
                f"Biểu mẫu đòi nhập {fields_str} nhưng khi bấm Gửi sẽ tuồn thẳng dữ liệu về Telegram Bot của kẻ gian — TUYỆT ĐỐI KHÔNG NHẬP!"
            )
        elif dest_type == "discord_webhook":
            f_sum = (
                f"Biểu mẫu đòi nhập {fields_str} nhưng khi bấm Gửi sẽ đẩy lén dữ liệu về kênh Discord Webhook bên ngoài — TUYỆT ĐỐI KHÔNG NHẬP!"
            )
        elif dest_type == "google_forms":
            f_sum = (
                f"Biểu mẫu đòi nhập {fields_str} nhưng lại lưu vào Google Forms/Sheet trung gian — dấu hiệu lừa đảo chiếm đoạt tài khoản!"
            )
        elif dest_type == "cross_origin":
            f_sum = (
                f"Biểu mẫu đòi nhập {fields_str} nhưng nút Gửi chuyển dữ liệu sang tên miền ngoài lạ '{target_dom}' thay vì '{page_registered_domain}'!"
            )
        elif is_official_brand:
            f_sum = (
                f"Biểu mẫu đòi nhập {fields_str} và gửi dữ liệu nội bộ về đúng máy chủ chính chủ '{page_registered_domain}'."
            )
        else:
            f_sum = (
                f"Biểu mẫu đòi nhập {fields_str} và gửi về máy chủ '{target_dom or page_registered_domain}' "
                "(trang chưa xác thực chính chủ — kiểm tra kỹ tên miền trước khi điền)."
            )

        sensitive_forms_audit.append(
            SensitiveFormAudit(
                form_index=idx,
                fields_detected=fields_vi,
                action_url=target_url,
                defanged_action=defang_url(target_url) if target_url else defang_url(page_url),
                destination_domain=target_dom or page_registered_domain,
                is_cross_origin=is_cross,
                destination_type=dest_type,  # type: ignore[arg-type]
                risk_level=risk_lv,  # type: ignore[arg-type]
                summary_vi=f_sum,
            )
        )

    # Nếu không có thẻ <form> bọc ngoài nhưng có ô input nhạy cảm (AJAX form)
    if not sensitive_forms_audit and sensitive_forms_count > 0:
        standalone_fields = _detect_field_labels(soup.find_all(["input", "textarea"]))
        if standalone_fields:
            f_str = ", ".join(standalone_fields)
            if js_exfil_kind == "telegram_bot":
                dest_t, r_lv, f_sum = (
                    "telegram_bot",
                    "danger",
                    f"Trang chứa ô nhập {f_str} (gửi qua JavaScript) và mã nguồn tuồn thẳng dữ liệu về Telegram Bot — TUYỆT ĐỐI KHÔNG NHẬP!",
                )
            elif js_exfil_kind == "discord_webhook":
                dest_t, r_lv, f_sum = (
                    "discord_webhook",
                    "danger",
                    f"Trang chứa ô nhập {f_str} (gửi qua JavaScript) và đẩy dữ liệu về Discord Webhook ngoài — TUYỆT ĐỐI KHÔNG NHẬP!",
                )
            elif js_exfil_kind == "google_forms":
                dest_t, r_lv, f_sum = (
                    "google_forms",
                    "danger",
                    f"Trang chứa ô nhập {f_str} nhưng đẩy dữ liệu vào Google Forms/Sheet trung gian — nguy cơ đánh cắp tài khoản!",
                )
            elif is_official_brand:
                dest_t, r_lv, f_sum = (
                    "same_origin",
                    "safe",
                    f"Trang có ô nhập {f_str} xử lý trực tiếp trên máy chủ chính chủ '{page_registered_domain}'.",
                )
            else:
                dest_t, r_lv, f_sum = (
                    "js_handler",
                    "warning",
                    f"Trang có ô nhập {f_str} gửi bằng JavaScript trên miền '{page_registered_domain}' (chưa xác thực chính chủ).",
                )
            standalone_action = _refang_url(js_exfil_ep) if js_exfil_ep else page_url
            standalone_dom = _registered_domain(standalone_action) or page_registered_domain
            sensitive_forms_audit.append(
                SensitiveFormAudit(
                    form_index=1,
                    fields_detected=standalone_fields,
                    action_url=standalone_action,
                    defanged_action=defang_url(standalone_action),
                    destination_domain=standalone_dom,
                    is_cross_origin=bool(js_exfil_kind),
                    destination_type=dest_t,  # type: ignore[arg-type]
                    risk_level=r_lv,  # type: ignore[arg-type]
                    summary_vi=f_sum,
                )
            )

    form_audit_summary_vi: str | None = None
    if sensitive_forms_audit:
        danger_forms = [f for f in sensitive_forms_audit if f.risk_level == "danger"]
        form_audit_summary_vi = danger_forms[0].summary_vi if danger_forms else sensitive_forms_audit[0].summary_vi

    # 3h. Cấp 30B — Bản đồ Script bên thứ 3 (<script src="...">)
    raw_script_map = extract_third_party_script_map(html_dom or "", page_url, page_registered_domain)
    third_party_scripts = [
        ThirdPartyScriptEntry(
            domain=item.domain,
            defanged_src=item.defanged_src,
            classification=item.classification,  # type: ignore[arg-type]
            label_vi=item.label_vi,
        )
        for item in raw_script_map
    ]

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

    has_any_active_threat = bool(
        fake_captcha_clickfix
        or has_critical_exfil
        or third_party_form_stealer_detected
        or prompt_injection_detected
        or bitb_detected
        or web3_drainer_detected
        or hidden_iframes_count > 0
        or bool(download_triggers)
        or keylogger_detected
        or cloaking_detected
        or sensitive_forms_count > 0
        or phishing_kit_info.matched
        or ssrf_subrequests_blocked > 0
    )

    if not has_any_active_threat:
        is_gate, provider = _detect_legitimate_bot_gate(
            page_title=page_title,
            html_dom=html_dom,
            http_status=http_status,
            response_headers=response_headers or {},
            soup=soup,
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

    if bot_gate_detected and not has_any_active_threat:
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
    else:
        # Tổng hợp điểm các bộ phát hiện Cấp 23–26
        if phishing_kit_info.matched:
            score = max(score + 45, 78)
            factors.append(
                RiskFactor(
                    code="PHISHING_KIT_SIMHASH_MATCH",
                    severity="danger",
                    score_delta=45,
                    title=f"Cấp 23 — Khớp dấu vân tay Phishing Kit (SimHash Hamming={phishing_kit_info.hamming_distance})",
                    explanation=phishing_kit_info.explanation_vi or "",
                )
            )
        if bitb_detected:
            score = max(score + 65, 88)
            factors.append(
                RiskFactor(
                    code="BITB_FAKE_LOGIN_WINDOW",
                    severity="danger",
                    score_delta=65,
                    title="Cấp 24 — Phát hiện cửa sổ đăng nhập giả trong trang (BitB — Veto Đỏ)",
                    explanation=(
                        "Trang web vẽ giả thanh địa chỉ HTTPS của Google/Facebook/Ngân hàng ngay bên trong trang hiện tại "
                        "để đánh lừa người dùng nhập mật khẩu."
                    ),
                )
            )
        if web3_drainer_detected:
            score = max(score + 68, 90)
            factors.append(
                RiskFactor(
                    code="WEB3_CRYPTO_DRAINER",
                    severity="danger",
                    score_delta=68,
                    title="Cấp 25 — Phát hiện mã độc rút ví tiền số Web3 / đòi 12–24 từ khôi phục (Veto Đỏ)",
                    explanation=(
                        "Trang web chứa lệnh cấp quyền rút ví tiền số (setApprovalForAll/eth_sign) hoặc đòi nhập 12/24 từ "
                        "khôi phục ví (Seed Phrase)."
                    ),
                )
            )
        if dark_patterns:
            pts = min(24, len(dark_patterns) * 14)
            score += pts
            factors.append(
                RiskFactor(
                    code="DARK_PATTERNS_DETECTED",
                    severity="warning",
                    score_delta=pts,
                    title=f"Cấp 26 — Phát hiện {len(dark_patterns)} bẫy tâm lý (Dark Patterns)",
                    explanation="; ".join(dark_patterns[:3]),
                )
            )
        if permission_abuses:
            pts = min(22, len(permission_abuses) * 12)
            score += pts
            factors.append(
                RiskFactor(
                    code="UNUSUAL_PERMISSION_ABUSE",
                    severity="warning",
                    score_delta=pts,
                    title=f"Cấp 26 — Trang lạ đòi {len(permission_abuses)} quyền nhạy cảm của trình duyệt",
                    explanation="; ".join(permission_abuses[:3]),
                )
            )

    if (
        is_official_brand
        and not has_critical_exfil
        and not prompt_injection_detected
        and not fake_captcha_clickfix
        and not bitb_detected
        and not web3_drainer_detected
    ):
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
        deobfuscation_layers=0 if bot_gate_detected else max_deob_layers,
        deobfuscation_techniques=[] if bot_gate_detected else deob_techniques,
        syntax_evasion_calls=[] if bot_gate_detected else syntax_evasion_calls,
        comments_stripped_count=total_comments_stripped,
        phishing_kit_match=None if bot_gate_detected else phishing_kit_info,
        bitb_detected=bitb_detected,
        web3_drainer_detected=web3_drainer_detected,
        dark_patterns=[] if bot_gate_detected else dark_patterns,
        permission_abuses=[] if bot_gate_detected else permission_abuses,
        sensitive_forms_audit=[] if bot_gate_detected else sensitive_forms_audit,
        form_audit_summary_vi=None if bot_gate_detected else form_audit_summary_vi,
        third_party_scripts=[] if bot_gate_detected else third_party_scripts,
    )
