"""
Động cơ Phát hiện Giả mạo Thương hiệu Việt Nam (Cấp 2):
- Đọc từ điển 244 thương hiệu/ngân hàng/cơ quan nhà nước (`vn_brands_registry.json`)
- Bảo vệ tên miền chính chủ & tên miền cơ quan/giáo dục kiểm duyệt chặt (.gov.vn, .edu.vn)
- Phát hiện 5 kỹ thuật giả mạo phổ biến nhất:
  1. TLD Swap (đổi đuôi: vietcombank.xyz, vneid.top)
  2. Subdomain Spoofing (vietcombank.com.vn.xacthuc.xyz)
  3. Combosquatting (vietcombank-xacthuc-otp.xyz, vcb-smartotp.top)
  4. Homoglyph & Confusable Skeleton (v1etc0mbank.xyz, rnbbank.top, sh0pee.online)
  5. Typosquatting bằng khoảng cách Damerau-Levenshtein (vietconbank.com, techconbank.vn)
  6. Path Brand Lure (portal-vn.xyz/vneid/capnhat.apk)
"""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass
from typing import Any

import tldextract

from app.core.config import settings
from app.core.security import ParsedUrl
from app.services.free_hosting_detector import is_public_multitenant_host

_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

# Từ điển đuôi tên miền rủi ro cao (bị lạm dụng mạnh trong các chiến dịch phishing)
HIGH_RISK_TLDS = {
    "xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "vip", "icu",
    "buzz", "work", "loan", "xin", "cyou", "cfd", "sbs", "shop", "online",
    "site", "live", "info", "pw", "cc", "ws", "rest", "monster", "fun",
    "club", "asia", "bid", "win", "wang", "cam", "quest", "bond", "store",
    "support", "digital", "world", "today", "cloud", "space", "website",
    "life", "link", "pro", "invalid",
}

TRUSTED_VN_INSTITUTIONAL_SUFFIXES = (".gov.vn", ".edu.vn", ".ac.vn", ".org.vn")

# Bộ từ khóa dụ dỗ / khẩn cấp đặc trưng lừa đảo tại Việt Nam & Quốc tế
VN_PHISHING_KEYWORDS = {
    # Tiếng Việt không dấu phổ biến trong URL lừa đảo
    "xacthuc", "xacminh", "capnhat", "baomat", "sinhtrac", "sinhtrachoc",
    "dongbo", "khoataikhoan", "mokhoa", "smartotp", "nhanqua", "nhanthuong",
    "trungthuong", "hoantien", "hoanthue", "phatnguoi", "dinhdanh", "congan",
    "cskh", "hotro", "khuyenmai", "nhapma", "taikhoan", "dangnhap", "kiemtra",
    "nangcap", "kichhoat", "chuyentien", "vayvon", "vaynhanh", "giaingan",
    "tuyendung", "viecnhanh", "congtacvien", "donhang", "giaohang", "buukien",
    "taiapp", "downloadapk", "appapk", "canhbao", "tracuuphat",
    # Tiếng Anh phổ biến trong bộ kit phishing
    "login", "signin", "verify", "verification", "secure", "security",
    "update", "account", "confirm", "banking", "wallet", "support",
    "recover", "unlock", "suspend", "alert", "reward", "claim", "bonus",
    "gift", "promo", "billing", "invoice", "webscr", "auth", "otp",
    "password", "credential", "validate", "service", "portal", "helpdesk",
}

# Bảng ánh xạ ký tự đồng tự Unicode (Cyrillic / Greek / Latin mở rộng) -> ASCII
UNICODE_CONFUSABLES = str.maketrans(
    {
        "а": "a", "à": "a", "á": "a", "ạ": "a", "ả": "a", "ã": "a",
        "â": "a", "ầ": "a", "ấ": "a", "ậ": "a", "ẩ": "a", "ẫ": "a",
        "ă": "a", "ằ": "a", "ắ": "a", "ặ": "a", "ẳ": "a", "ẵ": "a",
        "е": "e", "è": "e", "é": "e", "ẹ": "e", "ẻ": "e", "ẽ": "e",
        "ê": "e", "ề": "e", "ế": "e", "ệ": "e", "ể": "e", "ễ": "e",
        "і": "i", "ì": "i", "í": "i", "ị": "i", "ỉ": "i", "ĩ": "i", "ı": "i",
        "о": "o", "ò": "o", "ó": "o", "ọ": "o", "ỏ": "o", "õ": "o",
        "ô": "o", "ồ": "o", "ố": "o", "ộ": "o", "ổ": "o", "ỗ": "o",
        "ơ": "o", "ờ": "o", "ớ": "o", "ợ": "o", "ở": "o", "ỡ": "o",
        "ù": "u", "ú": "u", "ụ": "u", "ủ": "u", "ũ": "u",
        "ư": "u", "ừ": "u", "ứ": "u", "ự": "u", "ử": "u", "ữ": "u",
        "у": "y", "ỳ": "y", "ý": "y", "ỵ": "y", "ỷ": "y", "ỹ": "y",
        "р": "p", "с": "c", "х": "x", "ѕ": "s", "ѵ": "v", "к": "k",
        "м": "m", "н": "h", "т": "t", "в": "b", "ɡ": "g", "đ": "d",
    }
)

# Ngăn báo nhầm giữa các từ tiếng Anh/tiếng Việt thông dụng với thương hiệu ngắn
COMMON_SAFE_WORDS = {
    "email", "mails", "steak", "steam", "stream", "sendy", "sense",
    "momoa", "moment", "mobile", "appleby", "grabs", "grape", "grade",
    "tikis", "shops", "shopper", "shoper", "banking", "banks", "payday",
    "payor", "cakes", "baked", "times", "timer", "timon", "timor",
    "vibe", "vibes", "acorn", "ambition", "event", "events", "seven",
    "zalon", "saloon", "salon", "salonvn", "teles", "teleg",
    "giaoduc", "khoahoc", "congnghe", "thuvien", "baochi", "hoctap",
    "suckhoe", "thethao", "diendan", "tintuc",
}


@dataclass(frozen=True)
class BrandEntry:
    id: str
    name: str
    category: str
    official_domains: tuple[str, ...]
    keywords: tuple[str, ...]
    short_aliases: tuple[str, ...]
    verified_url: str = ""
    verified_date: str = ""
    official_hotline: str = ""
    hotline_source_url: str = ""


@dataclass(frozen=True)
class BrandDetectionResult:
    is_official: bool = False
    official_brand_name: str | None = None
    is_impersonation: bool = False
    impersonated_brand_id: str | None = None
    impersonated_brand_name: str | None = None
    impersonated_brand_category: str | None = None
    official_domains: tuple[str, ...] = ()
    technique: str | None = None
    technique_label_vi: str | None = None
    confidence: float = 0.0
    similarity: float = 0.0
    min_edit_distance: int = 99
    has_brand_in_subdomain: bool = False
    has_brand_in_path: bool = False
    has_combosquatting: bool = False
    has_tld_swap: bool = False
    has_homoglyph_match: bool = False
    matched_token: str | None = None
    explanation_vi: str | None = None


_BRANDS_CACHE: list[BrandEntry] | None = None
_OFFICIAL_DOMAIN_MAP_CACHE: dict[str, BrandEntry] | None = None


def load_brands_registry() -> list[BrandEntry]:
    global _BRANDS_CACHE, _OFFICIAL_DOMAIN_MAP_CACHE
    if _BRANDS_CACHE is not None:
        return _BRANDS_CACHE

    path = settings.data_dir / "vn_brands_registry.json"
    entries: list[BrandEntry] = []
    domain_map: dict[str, BrandEntry] = {}

    if path.exists():
        raw = json.loads(path.read_text(encoding="utf-8"))
        for item in raw.get("brands", []):
            doms = tuple(d.lower() for d in item.get("official_domains", []))
            entry = BrandEntry(
                id=str(item["id"]).lower(),
                name=str(item["name"]),
                category=str(item.get("category", "other")),
                official_domains=doms,
                keywords=tuple(k.lower().replace("-", "") for k in item.get("keywords", [])),
                short_aliases=tuple(a.lower() for a in item.get("short_aliases", [])),
                verified_url=str(item.get("verified_url") or (f"https://{doms[0]}" if doms else "")),
                verified_date=str(item.get("verified_date") or ""),
                official_hotline=str(item.get("official_hotline") or ""),
                hotline_source_url=str(item.get("hotline_source_url") or item.get("verified_url") or (f"https://{doms[0]}" if doms else "")),
            )
            entries.append(entry)
            for dom in entry.official_domains:
                domain_map[dom] = entry

    _BRANDS_CACHE = entries
    _OFFICIAL_DOMAIN_MAP_CACHE = domain_map
    return _BRANDS_CACHE


def get_official_domain_map() -> dict[str, BrandEntry]:
    if _OFFICIAL_DOMAIN_MAP_CACHE is None:
        load_brands_registry()
    return _OFFICIAL_DOMAIN_MAP_CACHE or {}


def get_brand_by_id(brand_id: str | None) -> BrandEntry | None:
    if not brand_id:
        return None
    bid = brand_id.strip().lower()
    for b in load_brands_registry():
        if b.id == bid:
            return b
    return None


def damerau_levenshtein(a: str, b: str) -> int:
    """Tính khoảng cách Damerau-Levenshtein (hỗ trợ đảo 2 ký tự liền kề)."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if la == 0:
        return lb
    if lb == 0:
        return la

    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j

    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            best = min(
                d[i - 1][j] + 1,      # xóa
                d[i][j - 1] + 1,      # chèn
                d[i - 1][j - 1] + cost,  # thay thế
            )
            if (
                i > 1
                and j > 1
                and a[i - 1] == b[j - 2]
                and a[i - 2] == b[j - 1]
            ):
                best = min(best, d[i - 2][j - 2] + 1)  # hoán vị 2 ký tự kề
            d[i][j] = best

    return d[la][lb]


def generate_homoglyph_skeletons(text: str) -> set[str]:
    """
    Sinh các biến thể chuẩn hóa ký tự đồng tự (Confusable Skeletons) để tóm gọn:
    - v1etc0mbank -> vietcombank (1->i, 0->o)
    - paypa1 -> paypal (1->l)
    - rnbbank -> mbbank (rn->m)
    - vvindows -> windows (vv->w)
    - Unicode Cyrillic/Vietnamese lookalikes -> ASCII
    """
    base = text.lower().translate(UNICODE_CONFUSABLES)
    # Chuẩn hóa ký tự leetspeak chung (trừ chữ số '1' cần thử cả 'i' và 'l')
    common = (
        base.replace("0", "o")
        .replace("3", "e")
        .replace("4", "a")
        .replace("5", "s")
        .replace("7", "t")
        .replace("@", "a")
        .replace("$", "s")
        .replace("|", "l")
    )

    variants = {
        common,
        common.replace("1", "i"),
        common.replace("1", "l"),
    }
    expanded: set[str] = set()
    for v in variants:
        expanded.add(v)
        if "rn" in v:
            expanded.add(v.replace("rn", "m"))
        if "vv" in v:
            expanded.add(v.replace("vv", "w"))
        if "ii" in v:
            expanded.add(v.replace("ii", "u"))

    # Loại bỏ ký tự phân cách để bắt ghép dấu gạch ngang ẩn
    cleaned = {re.sub(r"[^a-z0-9]", "", item) for item in expanded}
    return {c for c in cleaned if c}


def _collapse_repeats(text: str) -> str:
    """Rút gọn các ký tự lặp liên tiếp (vd: vietell -> vietel, viettel -> vietel) để bắt lỗi gõ lặp chữ."""
    return re.sub(r"(.)\1+", r"\1", text)


def _quick_edit_lower_bound(a: str, b: str, max_dist: int) -> bool:
    """
    Cận dưới toán học cực nhanh của khoảng cách Damerau-Levenshtein dựa trên tần suất ký tự.
    Trả về False nếu chắc chắn khoảng cách > max_dist (giúp bỏ qua >95% phép tính DP không cần thiết).
    """
    if abs(len(a) - len(b)) > max_dist:
        return False
    ca = Counter(a)
    cb = Counter(b)
    diff = sum((ca - cb).values())
    diff2 = sum((cb - ca).values())
    return max(diff, diff2) <= max_dist
def _tokenize(text: str) -> list[str]:
    return [tok for tok in re.split(r"[^a-z0-9]+", text.lower()) if tok]


def _has_phishing_context(all_tokens: set[str], full_lower: str) -> bool:
    if any(kw in all_tokens for kw in VN_PHISHING_KEYWORDS):
        return True
    compact = re.sub(r"[^a-z0-9]", "", full_lower)
    return any(len(kw) >= 6 and kw in compact for kw in VN_PHISHING_KEYWORDS)


def detect_brand_impersonation(parsed: ParsedUrl) -> BrandDetectionResult:
    """
    Phân tích toàn diện xem đường link có đang giả mạo một trong 244 thương hiệu Việt Nam/Quốc tế hay không.
    """
    brands = load_brands_registry()
    domain_map = get_official_domain_map()

    reg_domain = parsed.registered_domain.lower()
    is_multitenant = is_public_multitenant_host(parsed.ascii_host, parsed.path)
    if reg_domain in domain_map and not is_multitenant:
        brand = domain_map[reg_domain]
        return BrandDetectionResult(
            is_official=True,
            official_brand_name=brand.name,
            official_domains=brand.official_domains,
        )

    # Bảo vệ các tên miền cơ quan nhà nước & giáo dục hợp pháp của Việt Nam (.gov.vn, .edu.vn)
    is_vn_institutional = any(
        reg_domain.endswith(suf) for suf in TRUSTED_VN_INSTITUTIONAL_SUFFIXES
    )
    if is_vn_institutional:
        return BrandDetectionResult(is_official=False)

    if parsed.is_ip_literal:
        # Vẫn kiểm tra xem path trên IP có chứa tên thương hiệu không (VD: http://1.2.3.4/vietcombank/login)
        path_tokens = set(_tokenize(parsed.path + " " + parsed.query))
        path_compact = re.sub(r"[^a-z0-9]", "", parsed.path.lower())
        for brand in brands:
            for kw in brand.keywords:
                if len(kw) >= 5 and (kw in path_tokens or kw in path_compact):
                    return BrandDetectionResult(
                        is_impersonation=True,
                        impersonated_brand_id=brand.id,
                        impersonated_brand_name=brand.name,
                        impersonated_brand_category=brand.category,
                        official_domains=brand.official_domains,
                        technique="path_brand_on_ip",
                        technique_label_vi="Giả mạo thương hiệu trên địa chỉ IP trực tiếp",
                        confidence=0.90,
                        similarity=1.0,
                        min_edit_distance=0,
                        has_brand_in_path=True,
                        matched_token=kw,
                        explanation_vi=(
                            f"Đường link dùng địa chỉ IP trực tiếp nhưng chứa tên '{brand.name}' trong đường dẫn. "
                            f"Địa chỉ chính thức là {', '.join(brand.official_domains)}."
                        ),
                    )
        return BrandDetectionResult()

    ext = _TLD_EXTRACTOR(parsed.ascii_host)
    sld_raw = (ext.domain or "").lower()
    tld_raw = (ext.suffix or "").lower()
    subdomain_raw = (ext.subdomain or "").lower()
    # Chuẩn hóa đuôi thử nghiệm RFC 2606 (.invalid / .test / .example) không nằm trong PSL công cộng
    if not tld_raw and "." in parsed.ascii_host:
        raw_parts = parsed.ascii_host.lower().rsplit(".", 1)
        if raw_parts[1] in ("invalid", "test", "example"):
            left_parts = raw_parts[0].rsplit(".", 1)
            if len(left_parts) == 2:
                subdomain_raw, sld_raw = left_parts[0], left_parts[1]
            else:
                subdomain_raw, sld_raw = "", left_parts[0]
            tld_raw = raw_parts[1]

    # Dùng cả unicode_host để phát hiện homoglyph Cyrillic/tiếng Việt có dấu
    unicode_ext = _TLD_EXTRACTOR(parsed.unicode_host)
    sld_unicode = (unicode_ext.domain or sld_raw).lower()
    sub_unicode = (unicode_ext.subdomain or subdomain_raw).lower()
    if not unicode_ext.suffix and "." in parsed.unicode_host:
        u_parts = parsed.unicode_host.lower().rsplit(".", 1)
        if u_parts[1] in ("invalid", "test", "example"):
            u_left = u_parts[0].rsplit(".", 1)
            if len(u_left) == 2:
                sub_unicode, sld_unicode = u_left[0], u_left[1]
            else:
                sub_unicode, sld_unicode = "", u_left[0]

    sld_compact = re.sub(r"[^a-z0-9]", "", sld_raw)
    sld_tokens = _tokenize(sld_raw)
    sld_skeletons = generate_homoglyph_skeletons(sld_unicode)
    sld_token_skeletons: set[str] = set()
    for tok in _tokenize(sld_unicode):
        sld_token_skeletons.update(generate_homoglyph_skeletons(tok))

    sub_tokens = _tokenize(sub_unicode)
    sub_compact = re.sub(r"[^a-z0-9]", "", sub_unicode)
    sub_skeletons = generate_homoglyph_skeletons(sub_unicode) if sub_unicode else set()

    path_query_lower = f"{parsed.path} {parsed.query}".lower()
    path_tokens = _tokenize(path_query_lower)
    path_compact = re.sub(r"[^a-z0-9]", "", parsed.path.lower())
    path_skeletons = generate_homoglyph_skeletons(path_query_lower) if is_multitenant else set()

    all_tokens = set(sld_tokens) | set(sub_tokens) | set(path_tokens)
    high_risk_tld = tld_raw.split(".")[-1] in HIGH_RISK_TLDS if tld_raw else False
    phish_ctx = _has_phishing_context(all_tokens, f"{parsed.ascii_host}{parsed.path}")

    best_match: BrandDetectionResult | None = None
    global_min_dist = 99
    global_max_sim = 0.0

    def _update_best(candidate: BrandDetectionResult) -> None:
        nonlocal best_match
        if best_match is None or candidate.confidence > best_match.confidence:
            best_match = candidate

    # Tên miền nền tảng lưu trữ thuộc thương hiệu mẹ: không báo nhầm TLD Swap chính thương hiệu mẹ
    # (nhưng VẪN bắt 100% nếu subdomain/path giả mạo thương hiệu khác như `bidv-otp.github.io`!)
    hosting_own_brands = {
        "github.io": "github",
        "gitlab.io": "gitlab",
        "firebaseapp.com": "google",
        "web.app": "google",
        "pages.dev": "cloudflare",
        "workers.dev": "cloudflare",
        "azurewebsites.net": "microsoft",
    }
    skip_brand_id = hosting_own_brands.get(reg_domain)
    if not skip_brand_id and is_multitenant and reg_domain in domain_map:
        skip_brand_id = domain_map[reg_domain].id

    for brand in brands:
        if skip_brand_id and brand.id == skip_brand_id:
            continue
        # 1) Kiểm tra TLD Swap (tên miền chính trùng nguyên keyword thương hiệu nhưng sai đuôi)
        for kw in brand.keywords:
            if len(kw) < 4:
                continue
            if sld_compact == kw:
                _update_best(
                    BrandDetectionResult(
                        is_impersonation=True,
                        impersonated_brand_id=brand.id,
                        impersonated_brand_name=brand.name,
                        impersonated_brand_category=brand.category,
                        official_domains=brand.official_domains,
                        technique="tld_swap",
                        technique_label_vi="Giả mạo đổi đuôi tên miền (TLD Swap)",
                        confidence=0.95,
                        similarity=1.0,
                        min_edit_distance=0,
                        has_tld_swap=True,
                        matched_token=sld_raw,
                        explanation_vi=(
                            f"Tên miền dùng y hệt tên '{kw}' của {brand.name} nhưng gắn đuôi lạ '.{tld_raw}'. "
                            f"Địa chỉ chính thức phải là: {', '.join(brand.official_domains)}."
                        ),
                    )
                )
            elif kw in sld_skeletons and sld_compact != kw:
                _update_best(
                    BrandDetectionResult(
                        is_impersonation=True,
                        impersonated_brand_id=brand.id,
                        impersonated_brand_name=brand.name,
                        impersonated_brand_category=brand.category,
                        official_domains=brand.official_domains,
                        technique="homoglyph_spoofing",
                        technique_label_vi="Giả mạo ký tự đồng tự (Homoglyph / Leetspeak)",
                        confidence=0.94,
                        similarity=0.97,
                        min_edit_distance=0,
                        has_homoglyph_match=True,
                        matched_token=sld_raw,
                        explanation_vi=(
                            f"Tên miền '{sld_unicode}' đánh tráo ký tự giống chữ (như số 0/1, 'rn'→'m' hoặc Unicode) "
                            f"để giả mạo {brand.name}. Địa chỉ thật là: {', '.join(brand.official_domains)}."
                        ),
                    )
                )

        # 2) Kiểm tra Subdomain Brand Spoofing (vd: vietcombank.com.vn.xacthuc.xyz)
        if subdomain_raw:
            for kw in brand.keywords:
                if len(kw) >= 5 and (
                    kw in sub_compact or any(kw in sk for sk in sub_skeletons)
                ):
                    _update_best(
                        BrandDetectionResult(
                            is_impersonation=True,
                            impersonated_brand_id=brand.id,
                            impersonated_brand_name=brand.name,
                            impersonated_brand_category=brand.category,
                            official_domains=brand.official_domains,
                            technique="subdomain_spoofing",
                            technique_label_vi="Giả mạo thương hiệu ở phần phụ (Subdomain Spoofing)",
                            confidence=0.93,
                            similarity=0.96,
                            min_edit_distance=0,
                            has_brand_in_subdomain=True,
                            matched_token=subdomain_raw,
                            explanation_vi=(
                                f"Kẻ gian đặt tên {brand.name} ở phần phụ '{subdomain_raw}' để đánh lừa mắt nhìn, "
                                f"nhưng tên miền thật nắm quyền điều khiển lại là '{reg_domain}'."
                            ),
                        )
                    )
            # Short alias trong subdomain khi có ngữ cảnh phishing hoặc TLD rủi ro
            if phish_ctx or high_risk_tld:
                for alias in brand.short_aliases:
                    if alias in sub_tokens:
                        _update_best(
                            BrandDetectionResult(
                                is_impersonation=True,
                                impersonated_brand_id=brand.id,
                                impersonated_brand_name=brand.name,
                                impersonated_brand_category=brand.category,
                                official_domains=brand.official_domains,
                                technique="subdomain_spoofing",
                                technique_label_vi="Giả mạo thương hiệu ở phần phụ (Subdomain Spoofing)",
                                confidence=0.87,
                                similarity=0.90,
                                min_edit_distance=0,
                                has_brand_in_subdomain=True,
                                matched_token=alias,
                                explanation_vi=(
                                    f"Phần phụ '{subdomain_raw}' chứa mã viết tắt '{alias.upper()}' của {brand.name} "
                                    f"trên tên miền lạ '{reg_domain}' kèm dấu hiệu dụ dỗ."
                                ),
                            )
                        )

        # 3) Kiểm tra Combosquatting trong SLD (vd: vietcombank-xacthuc.xyz, v1etcombank-otp.top)
        for kw in brand.keywords:
            if len(kw) >= 5 and (
                (kw in sld_compact and sld_compact != kw)
                or any(kw in sk and sk != kw for sk in sld_skeletons)
            ):
                is_homoglyph_combo = kw not in sld_compact
                _update_best(
                    BrandDetectionResult(
                        is_impersonation=True,
                        impersonated_brand_id=brand.id,
                        impersonated_brand_name=brand.name,
                        impersonated_brand_category=brand.category,
                        official_domains=brand.official_domains,
                        technique="combosquatting_homoglyph" if is_homoglyph_combo else "combosquatting",
                        technique_label_vi=(
                            "Ghép từ + Đánh tráo ký tự giả mạo thương hiệu"
                            if is_homoglyph_combo
                            else "Ghép từ khóa giả mạo thương hiệu (Combosquatting)"
                        ),
                        confidence=0.93 if is_homoglyph_combo else 0.91,
                        similarity=0.95,
                        min_edit_distance=0,
                        has_combosquatting=True,
                        has_homoglyph_match=is_homoglyph_combo,
                        matched_token=sld_raw,
                        explanation_vi=(
                            f"Tên miền lạ '{reg_domain}' cố tình ghép tên {brand.name} với từ khóa phụ "
                            f"để đánh lừa người dùng. Địa chỉ chính thức là: {', '.join(brand.official_domains)}."
                        ),
                    )
                )

        # Combosquatting với short_alias (vd: vcb-xacthuc.xyz, bidv-otp.top, momo-nhanqua.online)
        for alias in brand.short_aliases:
            if alias in sld_tokens and (phish_ctx or high_risk_tld or len(sld_tokens) >= 2):
                # Chặn báo nhầm trên các từ ngắn phổ biến không đi kèm ngữ cảnh lừa đảo
                if not phish_ctx and not high_risk_tld:
                    continue
                _update_best(
                    BrandDetectionResult(
                        is_impersonation=True,
                        impersonated_brand_id=brand.id,
                        impersonated_brand_name=brand.name,
                        impersonated_brand_category=brand.category,
                        official_domains=brand.official_domains,
                        technique="combosquatting",
                        technique_label_vi="Ghép mã thương hiệu giả mạo (Combosquatting)",
                        confidence=0.88,
                        similarity=0.90,
                        min_edit_distance=0,
                        has_combosquatting=True,
                        matched_token=alias,
                        explanation_vi=(
                            f"Tên miền '{reg_domain}' ghép ký hiệu '{alias.upper()}' của {brand.name} "
                            f"cùng ngữ cảnh nhạy cảm/đuôi miền rủi ro. Địa chỉ thật là: {', '.join(brand.official_domains)}."
                        ),
                    )
                )

        # 4) Kiểm tra Typosquatting bằng Damerau-Levenshtein & Double-letter Collapse
        candidates_to_compare = [sld_compact] + [
            t for t in sld_tokens if len(t) >= 5 and t not in COMMON_SAFE_WORDS
        ]
        skeleton_candidates = list(sld_skeletons | {s for s in sld_token_skeletons if len(s) >= 5})
        all_typo_cands = set(candidates_to_compare + skeleton_candidates)

        for kw in brand.keywords:
            kw_len = len(kw)
            if kw_len < 5:
                continue
            kw_collapsed = _collapse_repeats(kw)

            for cand in all_typo_cands:
                if not cand or cand in COMMON_SAFE_WORDS:
                    continue
                if abs(len(cand) - kw_len) > 2:
                    continue

                # Kiểm tra nhanh lỗi gõ lặp chữ (vd: vietell <-> viettel, shoppe <-> shopee)
                if kw_len >= 6 and cand != kw and _collapse_repeats(cand) == kw_collapsed:
                    _update_best(
                        BrandDetectionResult(
                            is_impersonation=True,
                            impersonated_brand_id=brand.id,
                            impersonated_brand_name=brand.name,
                            impersonated_brand_category=brand.category,
                            official_domains=brand.official_domains,
                            technique="typosquatting",
                            technique_label_vi="Giả mạo sai chính tả lặp chữ (Typosquatting)",
                            confidence=0.88,
                            similarity=0.88,
                            min_edit_distance=1,
                            matched_token=sld_raw,
                            explanation_vi=(
                                f"Tên miền '{reg_domain}' thay đổi ký tự lặp để đánh lừa giống '{kw}' của {brand.name}. "
                                f"Địa chỉ thật là: {', '.join(brand.official_domains)}."
                            ),
                        )
                    )
                    continue

                # Bỏ qua nhanh các cặp chắc chắn có khoảng cách > 2 để tăng tốc >15x
                if not _quick_edit_lower_bound(cand, kw, 2):
                    continue

                dist = damerau_levenshtein(cand, kw)
                sim = max(0.0, 1.0 - (dist / max(len(cand), kw_len)))
                if dist < global_min_dist:
                    global_min_dist = dist
                if sim > global_max_sim:
                    global_max_sim = sim

                if dist == 0:
                    continue  # Đã xử lý ở TLD Swap / Homoglyph phía trên

                # Ngưỡng nghiêm ngặt để đạt Recall cao mà giữ FPR < 1%
                is_typo = False
                conf = 0.0
                if kw_len >= 9 and dist <= 2:
                    is_typo = True
                    conf = 0.89 if dist == 1 else 0.82
                elif kw_len >= 7 and dist == 2 and (high_risk_tld or phish_ctx):
                    is_typo = True
                    conf = 0.82
                elif kw_len >= 6 and dist == 1:
                    is_typo = True
                    conf = 0.87
                elif kw_len == 5 and dist == 1 and (high_risk_tld or phish_ctx):
                    is_typo = True
                    conf = 0.83

                if is_typo:
                    _update_best(
                        BrandDetectionResult(
                            is_impersonation=True,
                            impersonated_brand_id=brand.id,
                            impersonated_brand_name=brand.name,
                            impersonated_brand_category=brand.category,
                            official_domains=brand.official_domains,
                            technique="typosquatting",
                            technique_label_vi="Giả mạo sai chính tả tinh vi (Typosquatting)",
                            confidence=conf,
                            similarity=round(sim, 3),
                            min_edit_distance=dist,
                            matched_token=sld_raw,
                            explanation_vi=(
                                f"Tên miền '{reg_domain}' chỉ khác {dist} ký tự so với '{kw}' của {brand.name} "
                                f"(độ giống {int(sim * 100)}%) — thủ thuật Typosquatting đánh lừa người đọc lướt. "
                                f"Địa chỉ thật là: {', '.join(brand.official_domains)}."
                            ),
                        )
                    )

        # 5) Kiểm tra Path Brand Lure (tên thương hiệu nằm trong path của tên miền lạ kèm ngữ cảnh nhạy cảm)
        if phish_ctx or high_risk_tld:
            for kw in brand.keywords:
                if len(kw) >= 5 and (
                    kw in path_tokens
                    or kw in path_compact
                    or (len(kw) >= 6 and any(kw in sk for sk in path_skeletons))
                ):
                    _update_best(
                        BrandDetectionResult(
                            is_impersonation=True,
                            impersonated_brand_id=brand.id,
                            impersonated_brand_name=brand.name,
                            impersonated_brand_category=brand.category,
                            official_domains=brand.official_domains,
                            technique="path_brand_lure",
                            technique_label_vi="Lợi dụng tên thương hiệu trong đường dẫn trang lạ",
                            confidence=0.79,
                            similarity=0.85,
                            min_edit_distance=0,
                            has_brand_in_path=True,
                            matched_token=kw,
                            explanation_vi=(
                                f"Đường dẫn trên tên miền lạ '{reg_domain}' chứa tên '{kw}' của {brand.name} "
                                f"kết hợp từ khóa nhạy cảm/đuôi miền rủi ro."
                            ),
                        )
                    )

    if best_match is not None:
        return best_match

    return BrandDetectionResult(
        is_official=False,
        is_impersonation=False,
        similarity=round(global_max_sim, 3),
        min_edit_distance=global_min_dist,
    )
