"""
Cấp 30 — Bộ Phân loại Tên miền Sinh Tự động (DGA — Domain Generation Algorithm Classifier)
& Bản đồ Script Bên thứ 3 (Third-Party Script Provenance Map):
- Phân biệt tên miền sinh ngẫu nhiên bởi mã độc/botnet (vd: `xkq92mzvpl.top`, `qzxj84wkpv.xyz`)
  với tên miền/từ viết tắt Việt Nam hợp pháp (`vcb`, `fpt`, `vnpt`, `bidv`, `evn`, `hust`, `vtv`, `vov`, `acb`, `mwg`...)
  bằng phân tích thống kê ký tự siêu nhẹ (< 2ms, 0 MB GPU).
- Trích xuất bản đồ `<script src="...">` từ HTML DOM, phân loại rõ: Cùng miền · CDN uy tín · Miền ngoài lạ!
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

import tldextract
from bs4 import BeautifulSoup

from app.core.security import defang_url

_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

# Danh sách từ viết tắt Việt Nam & tổ chức phổ biến (tuyệt đối KHÔNG báo nhầm DGA!)
VN_SAFE_ACRONYMS = {
    "vcb", "fpt", "vnpt", "bidv", "evn", "hust", "vtv", "vov", "acb", "shb",
    "ocb", "msb", "tpb", "vpbank", "mbbank", "hnx", "hsx", "mwg", "pnj", "sjc",
    "dsvn", "ghn", "ghtk", "vng", "bkav", "csgt", "sbv", "mof", "moh", "moj",
    "mpi", "mt", "moc", "vnu", "uit", "ftu", "neu", "ueh", "ctu", "tmu",
    "hlu", "hmu", "hvtc", "hvnh", "ptit", "utc", "huce", "tdtu", "usth", "vgu",
    "rmit", "cgv", "nld", "sggp", "plo", "ncsc", "gdt", "mic", "moet", "moit",
    "mofa", "mard", "monre", "bvhttdl", "molisa", "vnnic", "vncert", "vneid",
    "bhxh", "tcbs", "ssi", "hnue", "hcmue", "hcmut", "hcmus", "vnuhcm", "actvn",
    "mta", "tnu", "qnu", "ntu", "dlu", "dav", "ajc", "hcma", "abbank", "lpbank",
    "vib", "hdbank", "eximbank", "seabank", "namabank", "vietbank", "pvcombank",
    "tiki", "sendo", "zalo", "momo", "vnpay", "napas", "shopee", "lazada", "grab",
    "be", "xanhsm", "vnpost", "genk", "soha", "cafef", "cafebiz", "znews", "24h",
    "olm", "azota", "shub", "viblo", "itviec", "topcv", "topdev", "chotot",
}

# Tập bigram ký tự tự nhiên phổ biến trong tiếng Anh & tiếng Việt không dấu
NATURAL_BIGRAMS = {
    "th", "he", "in", "er", "an", "re", "on", "at", "en", "nd", "ti", "es", "or", "te", "of",
    "ed", "is", "it", "al", "ar", "st", "to", "nt", "ng", "se", "ha", "as", "ou", "io", "le",
    "ve", "co", "me", "de", "hi", "ri", "ro", "ic", "ne", "ea", "ra", "ce", "li", "ch", "ll",
    "be", "ma", "si", "om", "ur", "ca", "el", "ta", "la", "ns", "di", "fo", "ho", "pe", "ec",
    "pr", "no", "ct", "us", "ac", "ot", "il", "tr", "ly", "nc", "et", "ut", "ss", "so", "rs",
    "un", "lo", "wa", "ge", "ie", "wh", "ee", "wi", "em", "ad", "ol", "rt", "po", "we", "na",
    "ul", "ni", "ts", "mo", "ow", "pa", "im", "mi", "ai", "sh", "ir", "su", "id", "os", "iv",
    "ia", "am", "fi", "ci", "vi", "pl", "ig", "tu", "ev", "ld", "ry", "mp", "fe", "bl", "ab",
    "gh", "ty", "op", "wo", "sa", "ay", "ex", "ke", "fr", "oo", "av", "ag", "if", "ap", "gr",
    "od", "bo", "sp", "rd", "do", "uc", "bu", "ei", "ov", "by", "rm", "ep", "tt", "oc", "fa",
    "ef", "cu", "rn", "sc", "gi", "da", "va", "ba", "nh", "kh", "ph", "qu", "tr", "ch", "ao",
    "au", "oi", "ui", "ua", "ia", "oa", "oe", "ue", "uy", "ay", "ey", "ye", "ie", "uo", "iu",
    "eu", "nh", "ng", "th", "ph", "kh", "gh", "tr", "ch", "gi", "qu", "vn", "hn", "hc", "cm",
    "bn", "dn", "dt", "ct", "bk", "kt", "tc", "nh", "ck", "tv", "tp", "th", "pt", "gd", "dt",
    "tt", "cn", "mt", "yt", "nn", "xd", "gt", "vt", "at", "an", "on", "en", "in", "un", "am",
    "om", "em", "im", "um", "ap", "op", "ep", "ip", "up", "at", "ot", "et", "it", "ut", "ac",
    "oc", "ec", "ic", "uc", "ak", "ok", "ek", "ik", "uk", "du", "lu", "mu", "nu", "pu", "ru",
    "vu", "xu", "tu", "gu", "hu", "ku", "su", "bo", "co", "do", "go", "ho", "ko", "lo", "mo",
    "no", "po", "ro", "so", "to", "vo", "xo", "ba", "ca", "da", "ga", "ha", "ka", "la", "ma",
    "na", "pa", "ra", "sa", "ta", "va", "xa", "bi", "ci", "di", "gi", "hi", "ki", "li", "mi",
    "ni", "pi", "ri", "si", "ti", "vi", "xi", "be", "ce", "de", "ge", "he", "ke", "le", "me",
    "ne", "pe", "re", "se", "te", "ve", "xe", "my", "ny", "ky", "ly", "py", "sy", "ty", "vy",
    "up", "go", "io", "ai", "tv", "me", "vn", "uk", "us", "sg", "jp", "kr", "eu", "de", "fr",
    "br", "cr", "dr", "fl", "gl", "pl", "sl", "cl", "sw", "tw", "st", "sk", "sm", "sn", "sp",
    "ck", "nk", "rk", "lk", "mp", "nt", "nd", "lt", "ft", "pt", "xt", "ct", "rd", "ld", "rb",
    "rm", "rn", "lm", "ln", "lp", "rp", "lf", "rf", "ls", "rs", "ns", "ms", "bs", "ds", "gs",
    "ks", "ps", "ts", "vs", "ws", "ys", "ed", "er", "es", "ly", "al", "ic", "or", "ar", "en",
    "an", "in", "on", "un", "is", "us", "os", "as", "it", "et", "at", "ot", "ut", "el", "il",
    "ol", "ul", "eb", "ib", "ob", "ub", "ab", "eg", "ig", "og", "ug", "ag", "ev", "iv", "ov",
    "uv", "av", "ew", "iw", "ow", "aw", "ex", "ix", "ox", "ax", "ez", "iz", "oz", "az", "ey",
    "oy", "ay", "uy", "iy", "wa", "we", "wi", "wo", "wu", "ya", "ye", "yi", "yo", "yu", "za",
    "ze", "zi", "zo", "zu", "ja", "je", "ji", "jo", "ju", "fa", "fe", "fi", "fo", "fu", "ka",
}

VOWELS = set("aeiouy")
RARE_DGA_CHARS = set("qxzjkwvf")

TRUSTED_CDN_DOMAINS = {
    "googleapis.com",
    "gstatic.com",
    "googletagmanager.com",
    "google-analytics.com",
    "googlesyndication.com",
    "google.com",
    "cloudflare.com",
    "cdnjs.cloudflare.com",
    "jsdelivr.net",
    "unpkg.com",
    "jquery.com",
    "bootstrapcdn.com",
    "fontawesome.com",
    "facebook.net",
    "connect.facebook.net",
    "zalo.me",
    "zdn.vn",
    "vnecdn.net",
    "mediacdn.vn",
    "tuoitre.vn",
    "thanhnien.vn",
    "dantri.com.vn",
    "vietnamnet.vn",
    "fpt.vn",
    "akamaihd.net",
    "akamaized.net",
    "fastly.net",
    "cloudfront.net",
    "sentry.io",
    "recaptcha.net",
    "hcaptcha.com",
    "challenges.cloudflare.com",
}


@dataclass
class DgaDetectionResult:
    is_dga: bool = False
    dga_score: int = 0
    label_checked: str = ""
    reason_vi: str | None = None


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for c in s:
        counts[c] = counts.get(c, 0) + 1
    n = len(s)
    return -sum((cnt / n) * math.log2(cnt / n) for cnt in counts.values())


def detect_dga_domain(hostname: str, *, is_official: bool = False) -> DgaDetectionResult:
    """
    Cấp 30A — Phân loại tên miền sinh tự động (DGA) siêu nhẹ (< 1ms).
    Tuyệt đối không báo nhầm từ viết tắt VN (`vcb`, `fpt`, `vnpt`, `bidv`, `hust`...) hay tên miền có dấu gạch nối tự nhiên!
    """
    if is_official:
        return DgaDetectionResult(is_dga=False, dga_score=0, label_checked=hostname)

    ext = _TLD_EXTRACTOR(hostname or "")
    sld = (ext.domain or "").lower().strip()
    if not sld or sld in VN_SAFE_ACRONYMS:
        return DgaDetectionResult(is_dga=False, dga_score=0, label_checked=sld)

    # Bỏ qua nhãn quá ngắn (<= 7 ký tự — hầu hết là từ viết tắt / tên công ty hợp pháp như `vtv`, `genk`, `vnpt`, `chotot`)
    clean = re.sub(r"[^a-z0-9]", "", sld)
    if len(clean) < 8:
        return DgaDetectionResult(is_dga=False, dga_score=0, label_checked=sld)

    # Nếu có dấu gạch nối phân tách từ đọc được bình thường (vd: `bao-hiem-xa-hoi`, `on-thi-thpt-2027`) -> kiểm từng mảnh
    parts = [p for p in sld.split("-") if p]
    if len(parts) >= 2 and all(len(p) <= 7 for p in parts):
        return DgaDetectionResult(is_dga=False, dga_score=0, label_checked=sld)

    # Đánh giá trên chuỗi chính (chọn phần dài nhất nếu có gạch nối)
    target = max(parts, key=len) if parts else clean
    if len(target) < 8:
        return DgaDetectionResult(is_dga=False, dga_score=0, label_checked=sld)

    alpha_only = re.sub(r"[^a-z]", "", target)
    digit_count = sum(1 for c in target if c.isdigit())
    digit_ratio = digit_count / len(target)
    # Số lần xen kẽ chữ <-> số (vd: `x9k2m7p4` có transitions >= 4, còn `tin123` chỉ có 1!)
    transitions = sum(
        1 for i in range(len(target) - 1) if target[i].isdigit() != target[i + 1].isdigit()
    )

    vowel_count = sum(1 for c in alpha_only if c in VOWELS)
    vowel_ratio = vowel_count / max(1, len(alpha_only))
    max_cons_run = max((len(m.group(0)) for m in re.finditer(r"[^aeiouy0-9]+", target)), default=0)

    # Tỷ lệ bigram tự nhiên (Anh/Việt)
    bigrams = [alpha_only[i : i + 2] for i in range(len(alpha_only) - 1)]
    natural_ratio = (
        sum(1 for bg in bigrams if bg in NATURAL_BIGRAMS) / max(1, len(bigrams))
        if bigrams
        else 1.0
    )
    rare_ratio = sum(1 for c in alpha_only if c in RARE_DGA_CHARS) / max(1, len(alpha_only))
    ent = _shannon_entropy(target)

    score = 0
    reasons: list[str] = []

    if natural_ratio < 0.35:
        score += 36
        reasons.append(f"tổ hợp ký tự bất thường ({int(natural_ratio * 100)}% bigram tự nhiên)")
    elif natural_ratio < 0.50:
        score += 18

    if max_cons_run >= 6:
        score += 30
        reasons.append(f"chuỗi {max_cons_run} phụ âm liên tiếp không phát âm được")
    elif max_cons_run == 5 and vowel_ratio < 0.25:
        score += 18

    if vowel_ratio < 0.14 and len(alpha_only) >= 8:
        score += 24
        reasons.append(f"gần như không có nguyên âm ({int(vowel_ratio * 100)}%)")
    elif vowel_ratio < 0.20 and len(alpha_only) >= 10:
        score += 12

    if transitions >= 4 and digit_ratio >= 0.20:
        score += 28
        reasons.append(f"chữ và số trộn ngẫu nhiên ({transitions} lần đổi kiểu)")
    elif transitions >= 3 and digit_ratio >= 0.25 and natural_ratio < 0.55:
        score += 16

    if ent >= 3.55 and len(target) >= 12 and natural_ratio < 0.55:
        score += 18
        reasons.append(f"độ hỗn loạn ký tự cao (Entropy {ent:.2f})")

    if rare_ratio >= 0.30 and natural_ratio < 0.50:
        score += 14

    # Giảm mạnh điểm nếu tên miền có chuỗi năm hợp lệ như 2025/2026/2027 và bigram tự nhiên >= 0.55
    if natural_ratio >= 0.60 and max_cons_run <= 4 and transitions <= 2:
        score = min(score, 20)

    score = max(0, min(100, score))
    is_dga = score >= 55
    reason_vi = (
        f"Tên miền '{sld}' có dấu hiệu sinh tự động bởi thuật toán (DGA): {', '.join(reasons[:3])}."
        if is_dga
        else None
    )
    return DgaDetectionResult(is_dga=is_dga, dga_score=score, label_checked=sld, reason_vi=reason_vi)


@dataclass
class ThirdPartyScriptItem:
    domain: str
    defanged_src: str
    classification: str  # "same_origin" | "trusted_cdn" | "unknown_external"
    label_vi: str


def extract_third_party_script_map(
    html_dom: str,
    page_url: str,
    page_registered_domain: str,
) -> list[ThirdPartyScriptItem]:
    """
    Cấp 30B — Lập bản đồ nguồn `<script src="...">` bên thứ 3 để người dùng thấy trang đang kéo mã JS từ đâu.
    """
    if not html_dom:
        return []
    soup = BeautifulSoup(html_dom[:250_000], "html.parser")
    items: list[ThirdPartyScriptItem] = []
    seen_srcs: set[str] = set()
    page_reg = (page_registered_domain or "").lower()

    for sc in soup.find_all("script", src=True):
        raw_src = str(sc.get("src") or "").strip()
        if not raw_src or raw_src.startswith(("data:", "blob:", "javascript:")):
            continue
        abs_url = urljoin(page_url, raw_src)
        if abs_url in seen_srcs:
            continue
        seen_srcs.add(abs_url)
        host = (urlsplit(abs_url).hostname or "").lower()
        ext = _TLD_EXTRACTOR(host)
        reg = f"{ext.domain}.{ext.suffix}".lower() if (ext.domain and ext.suffix) else host

        if not reg or reg == page_reg:
            cls = "same_origin"
            lbl = "Cùng tên miền"
        elif reg in TRUSTED_CDN_DOMAINS or host in TRUSTED_CDN_DOMAINS:
            cls = "trusted_cdn"
            lbl = "CDN / Thư viện uy tín"
        else:
            cls = "unknown_external"
            lbl = "Script miền ngoài lạ"

        items.append(
            ThirdPartyScriptItem(
                domain=reg or host,
                defanged_src=defang_url(abs_url[:140]),
                classification=cls,
                label_vi=lbl,
            )
        )
        if len(items) >= 25:
            break
    return items
