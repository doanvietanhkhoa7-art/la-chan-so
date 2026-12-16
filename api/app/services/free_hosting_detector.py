"""
Cấp 17 — Bộ Phát hiện Lừa đảo Ký sinh Nền tảng Lưu trữ & Cloud Miễn phí (Abused Cloud & Free Hosting Detector):
- Nhận diện 68+ nền tảng phổ biến thường bị kẻ gian tận dụng dựng trang lừa đảo miễn phí tại VN & quốc tế
  (Firebase `web.app`/`firebaseapp.com`, Cloudflare `pages.dev`/`workers.dev`, `netlify.app`, `vercel.app`,
  `sites.google.com`, `canva.site`, `github.io`, `onrender.com`, `ngrok-free.app`, `trycloudflare.com`, Dynamic DNS...).
- Nguyên tắc 0% Báo oan (Zero False Positive):
  * Trang blog/dự án học tập/portfolio bình thường trên hosting miễn phí => chỉ gắn nhãn thông tin, KHÔNG phạt điểm!
  * Chỉ nâng cảnh báo mạnh khi URL/path/HTML có dấu hiệu giả mạo thương hiệu VN, từ khóa lừa đảo nhạy cảm
    (OTP/sinh trắc/VNeID/đăng nhập/trúng thưởng/nhận quà) hoặc biểu mẫu đòi mật khẩu/OTP.
  * Ngân hàng, cơ quan nhà nước (.gov.vn) và ví điện tử hợp pháp KHÔNG BAO GIỜ đặt cổng đăng nhập trên hosting miễn phí!
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from app.models.schemas import BrandImpersonationInfo

# Danh mục 68+ nền tảng lưu trữ, tạo trang miễn phí, biểu mẫu, đường hầm & Dynamic DNS
FREE_HOSTING_PLATFORMS: dict[str, tuple[str, str]] = {
    # --- Cloud & Static Hosting ---
    "web.app": ("Firebase Hosting (Google)", "cloud_hosting"),
    "firebaseapp.com": ("Firebase Hosting (Google)", "cloud_hosting"),
    "pages.dev": ("Cloudflare Pages", "cloud_hosting"),
    "workers.dev": ("Cloudflare Workers", "cloud_hosting"),
    "r2.dev": ("Cloudflare R2 Public", "cloud_hosting"),
    "netlify.app": ("Netlify", "cloud_hosting"),
    "vercel.app": ("Vercel", "cloud_hosting"),
    "now.sh": ("Vercel Legacy", "cloud_hosting"),
    "onrender.com": ("Render Cloud", "cloud_hosting"),
    "github.io": ("GitHub Pages", "cloud_hosting"),
    "gitlab.io": ("GitLab Pages", "cloud_hosting"),
    "bitbucket.io": ("Bitbucket Cloud Pages", "cloud_hosting"),
    "surge.sh": ("Surge.sh", "cloud_hosting"),
    "herokuapp.com": ("Heroku", "cloud_hosting"),
    "fly.dev": ("Fly.io", "cloud_hosting"),
    "railway.app": ("Railway", "cloud_hosting"),
    "replit.app": ("Replit", "cloud_hosting"),
    "repl.co": ("Replit Legacy", "cloud_hosting"),
    "glitch.me": ("Glitch", "cloud_hosting"),
    "azurewebsites.net": ("Azure App Service", "cloud_hosting"),
    "azurestaticapps.net": ("Azure Static Web Apps", "cloud_hosting"),
    "cloudfront.net": ("AWS CloudFront", "cloud_hosting"),
    "s3.amazonaws.com": ("AWS S3 Bucket", "cloud_hosting"),
    "storage.googleapis.com": ("Google Cloud Storage", "cloud_hosting"),
    "deno.dev": ("Deno Deploy", "cloud_hosting"),
    "koyeb.app": ("Koyeb", "cloud_hosting"),
    "zeabur.app": ("Zeabur", "cloud_hosting"),
    "cyclic.app": ("Cyclic", "cloud_hosting"),
    "adaptable.app": ("Adaptable", "cloud_hosting"),
    "pythonanywhere.com": ("PythonAnywhere", "cloud_hosting"),
    "streamlit.app": ("Streamlit Cloud", "cloud_hosting"),
    "gradio.live": ("Gradio Live", "cloud_hosting"),
    "hf.space": ("Hugging Face Spaces", "cloud_hosting"),
    "b-cdn.net": ("BunnyCDN", "cloud_hosting"),
    "ipfs.io": ("IPFS Gateway", "cloud_hosting"),
    "cloudflare-ipfs.com": ("Cloudflare IPFS", "cloud_hosting"),
    "dweb.link": ("IPFS dweb.link", "cloud_hosting"),
    "000webhostapp.com": ("000webhost Free", "cloud_hosting"),
    "infinityfreeapp.com": ("InfinityFree", "cloud_hosting"),
    "rf.gd": ("InfinityFree (rf.gd)", "cloud_hosting"),
    "epizy.com": ("InfinityFree (epizy)", "cloud_hosting"),
    "great-site.net": ("InfinityFree (great-site)", "cloud_hosting"),
    "byethost.com": ("ByetHost Free", "cloud_hosting"),
    # --- Site Builders, Blogs & Link-in-Bio ---
    "sites.google.com": ("Google Sites", "site_builder"),
    "canva.site": ("Canva Websites", "site_builder"),
    "notion.site": ("Notion Public Page", "site_builder"),
    "blogspot.com": ("Blogger / Blogspot", "site_builder"),
    "wordpress.com": ("WordPress.com", "site_builder"),
    "wixsite.com": ("Wix Free Site", "site_builder"),
    "weebly.com": ("Weebly Free Site", "site_builder"),
    "carrd.co": ("Carrd", "site_builder"),
    "tilda.ws": ("Tilda Publishing", "site_builder"),
    "bitrix24.site": ("Bitrix24 Site", "site_builder"),
    "godaddysites.com": ("GoDaddy Website Builder", "site_builder"),
    "myshopify.com": ("Shopify Storefront", "site_builder"),
    "webflow.io": ("Webflow Staging", "site_builder"),
    "framer.website": ("Framer Free Site", "site_builder"),
    "linktr.ee": ("Linktree", "site_builder"),
    "bio.link": ("Bio.link", "site_builder"),
    "beacons.ai": ("Beacons", "site_builder"),
    "telegra.ph": ("Telegraph", "site_builder"),
    # --- Online Forms ---
    "forms.gle": ("Google Forms", "form_service"),
    "docs.google.com": ("Google Docs / Forms", "form_service"),
    "forms.office.com": ("Microsoft Forms", "form_service"),
    "jotform.com": ("JotForm", "form_service"),
    "tally.so": ("Tally Forms", "form_service"),
    # --- Tunnels & Dynamic DNS ---
    "trycloudflare.com": ("Cloudflare Quick Tunnel", "tunnel_ddns"),
    "ngrok-free.app": ("ngrok Free Tunnel", "tunnel_ddns"),
    "ngrok.io": ("ngrok Tunnel", "tunnel_ddns"),
    "loca.lt": ("LocalTunnel", "tunnel_ddns"),
    "serveo.net": ("Serveo Tunnel", "tunnel_ddns"),
    "duckdns.org": ("DuckDNS", "tunnel_ddns"),
    "ddns.net": ("No-IP Dynamic DNS", "tunnel_ddns"),
    "hopto.org": ("No-IP Dynamic DNS", "tunnel_ddns"),
    "zapto.org": ("No-IP Dynamic DNS", "tunnel_ddns"),
    "no-ip.org": ("No-IP Dynamic DNS", "tunnel_ddns"),
    "sytes.net": ("No-IP Dynamic DNS", "tunnel_ddns"),
}

CATEGORY_LABELS_VI = {
    "cloud_hosting": "Nền tảng Lưu trữ Cloud Miễn phí",
    "site_builder": "Nền tảng Tạo Trang Web Miễn phí",
    "form_service": "Dịch vụ Biểu mẫu Trực tuyến",
    "tunnel_ddns": "Đường hầm Tạm thời / Dynamic DNS",
}

# Từ khóa lừa đảo nhạy cảm khi xuất hiện trong subdomain/path của trang hosting miễn phí
SENSITIVE_LURE_TOKENS = (
    "otp",
    "smartotp",
    "login",
    "signin",
    "dangnhap",
    "verify",
    "xacthuc",
    "xacminh",
    "sinhtrac",
    "sinhtrachoc",
    "biometric",
    "capnhat",
    "dinhdanh",
    "vneid",
    "cccd",
    "baomat",
    "khoataikhoan",
    "mokhoa",
    "nhanqua",
    "trungthuong",
    "hoantien",
    "nhantien",
    "giaingan",
    "vayvon",
    "hoadon",
    "tien-dien",
    "tiendien",
    "tuyendung-ctv",
    "viec-nhe",
    "banking",
    "ebanking",
    "ibanking",
    "digibank",
    "wallet",
    "seedphrase",
    "password",
    "matkhau",
    "kyc",
    "chinhphu",
    "congan",
    "toaan",
    "thue",
)

# Từ khóa thương hiệu lớn dễ bị kẻ gian đặt làm slug trên hosting miễn phí (sites.google.com/view/vietcombank-...)
_BRAND_SLUG_TOKENS: list[tuple[str, str]] | None = None


def _get_brand_slug_tokens() -> list[tuple[str, str]]:
    global _BRAND_SLUG_TOKENS
    if _BRAND_SLUG_TOKENS is not None:
        return _BRAND_SLUG_TOKENS
    from app.services.brand_detector import load_brands_registry

    tokens: list[tuple[str, str]] = []
    seen: set[str] = set()
    for b in load_brands_registry():
        cands = [b.id.lower()]
        for d in b.official_domains:
            lbl = d.lower().split(".")[0]
            if len(lbl) >= 4:
                cands.append(lbl)
        for alias in b.short_aliases:
            al = alias.lower().strip()
            if len(al) >= 4:
                cands.append(al)
        for tok in cands:
            norm = re.sub(r"[^a-z0-9]", "", tok.lower())
            if len(norm) >= 4 and norm not in seen and norm not in {"news", "mail", "bank", "shop", "game", "home", "docs"}:
                seen.add(norm)
                tokens.append((norm, b.name))
    # Sắp xếp dài trước để khớp chính xác nhất
    tokens.sort(key=lambda x: len(x[0]), reverse=True)
    _BRAND_SLUG_TOKENS = tokens
    return _BRAND_SLUG_TOKENS


@dataclass
class FreeHostingCheck:
    is_free_hosting: bool = False
    platform_domain: str | None = None
    platform_name: str | None = None
    category: str | None = None
    category_label_vi: str | None = None
    abuse_suspected: bool = False
    risk_delta: int = 0
    matched_brand_in_slug: str | None = None
    matched_lures: list[str] = field(default_factory=list)
    explanation_vi: str | None = None


def match_free_hosting_platform(hostname: str) -> tuple[str, str, str] | None:
    """Kiểm tra xem hostname có nằm trên 1 trong 68+ nền tảng hosting miễn phí hay không."""
    h = (hostname or "").lower().strip(".")
    if not h:
        return None
    for domain, (name, cat) in FREE_HOSTING_PLATFORMS.items():
        if h == domain or h.endswith("." + domain):
            return domain, name, cat
    return None


def is_public_multitenant_host(hostname: str, path: str = "") -> bool:
    """
    Nhận diện các host lưu trữ/tạo trang/biểu mẫu công khai đa người dùng
    (vd: `sites.google.com`, `docs.google.com/forms`, `storage.googleapis.com`, `forms.office.com`,
    `web.app`, `github.io`, `onrender.com`...).
    Các địa chỉ này TUYỆT ĐỐI KHÔNG được kế thừa cờ chính chủ từ tên miền cha (`google.com`, `office.com`)!
    """
    h = (hostname or "").lower().strip(".")
    if not h:
        return False
    if h == "docs.google.com" or h.endswith(".docs.google.com"):
        return "/forms" in (path or "").lower()
    return match_free_hosting_platform(h) is not None


def inspect_free_hosting_abuse(
    *,
    normalized_url: str,
    hostname: str,
    brand_imp: BrandImpersonationInfo | None = None,
    is_official_whitelisted: bool = False,
    sensitive_forms_count: int = 0,
) -> FreeHostingCheck:
    """
    Kiểm toán lạm dụng nền tảng lưu trữ miễn phí (Cấp 17):
    - Không phạt trang chính chủ (ví dụ `la-chan-so.onrender.com`) hay blog/dự án học tập sạch.
    - Siết mạnh khi thấy thương hiệu VN / từ khóa lừa đảo nhạy cảm / biểu mẫu mật khẩu nằm trên hosting miễn phí!
    """
    matched = match_free_hosting_platform(hostname)
    if not matched:
        return FreeHostingCheck(is_free_hosting=False)

    platform_domain, platform_name, category = matched
    cat_vi = CATEGORY_LABELS_VI.get(category, "Nền tảng Lưu trữ Miễn phí")

    if is_official_whitelisted:
        return FreeHostingCheck(
            is_free_hosting=True,
            platform_domain=platform_domain,
            platform_name=platform_name,
            category=category,
            category_label_vi=cat_vi,
            abuse_suspected=False,
            risk_delta=0,
            explanation_vi=f"Đang chạy trên {platform_name} nhưng đã được xác minh trong danh sách chính chủ.",
        )

    from app.services.brand_detector import generate_homoglyph_skeletons

    parsed = urlsplit(normalized_url)
    host_lower = hostname.lower()
    # Lấy phần subdomain người dùng tự đặt (bỏ phần đuôi nền tảng)
    if host_lower == platform_domain:
        sub_slug = ""
    else:
        sub_slug = host_lower[: -(len(platform_domain) + 1)]
    path_and_query = f"{parsed.path or ''} {parsed.query or ''}".lower()
    combined_slug = f"{sub_slug} {path_and_query}"
    # Chuẩn hóa ký tự để bắt cả biến thể leetspeak (v1etcombank, m0m0, vn3id)
    tokens_raw = [t for t in re.split(r"[^a-z0-9]+", combined_slug) if t]
    joined_skeletons = generate_homoglyph_skeletons("".join(tokens_raw))
    token_norms: set[str] = set()
    for t in tokens_raw:
        if len(t) >= 3:
            token_norms.add(t)
            token_norms.update(generate_homoglyph_skeletons(t))

    # 1. Tìm từ khóa lừa đảo nhạy cảm trong subdomain / path
    lures: list[str] = []
    for kw in SENSITIVE_LURE_TOKENS:
        kw_clean = kw.replace("-", "")
        if kw in combined_slug or kw_clean in token_norms or any(kw_clean in js for js in joined_skeletons):
            lures.append(kw)
    lures = sorted(set(lures))[:6]

    # 2. Kiểm tra mạo danh thương hiệu trong subdomain hoặc path (đặc biệt hiệu quả với sites.google.com/view/..., forms.gle)
    brand_hit: str | None = None
    if brand_imp and brand_imp.detected and brand_imp.brand_name:
        brand_hit = brand_imp.brand_name
    else:
        for b_norm, b_name in _get_brand_slug_tokens():
            if b_norm in token_norms or (len(b_norm) >= 6 and any(b_norm in js for js in joined_skeletons)):
                brand_hit = b_name
                break

    # 3. Đánh giá rủi ro có chọn lọc (0% báo oan trang sạch!)
    is_tunnel = category == "tunnel_ddns"
    is_form = category == "form_service" and ("/forms/" in path_and_query or platform_domain != "docs.google.com")

    if brand_hit and (lures or sensitive_forms_count > 0 or is_form or is_tunnel):
        return FreeHostingCheck(
            is_free_hosting=True,
            platform_domain=platform_domain,
            platform_name=platform_name,
            category=category,
            category_label_vi=cat_vi,
            abuse_suspected=True,
            risk_delta=52,
            matched_brand_in_slug=brand_hit,
            matched_lures=lures,
            explanation_vi=(
                f"NGUY HIỂM — Ký sinh {platform_name}: Đường link chứa dấu hiệu thương hiệu '{brand_hit}' "
                f"kết hợp nội dung nhạy cảm ({', '.join(lures) or 'biểu mẫu thu thập thông tin'}). "
                f"Tổ chức/ngân hàng chính thống KHÔNG BAO GIỜ đặt cổng đăng nhập hay xác thực trên nền tảng miễn phí '{platform_domain}'!"
            ),
        )

    if brand_hit:
        return FreeHostingCheck(
            is_free_hosting=True,
            platform_domain=platform_domain,
            platform_name=platform_name,
            category=category,
            category_label_vi=cat_vi,
            abuse_suspected=True,
            risk_delta=42,
            matched_brand_in_slug=brand_hit,
            matched_lures=lures,
            explanation_vi=(
                f"CẢNH BÁO CAO — Giả mạo trên {platform_name}: Xuất hiện tên thương hiệu '{brand_hit}' "
                f"trên nền tảng lưu trữ miễn phí '{platform_domain}' (không phải tên miền chính chủ)."
            ),
        )

    if (len(lures) >= 2) or (lures and (sensitive_forms_count > 0 or is_tunnel or is_form)):
        return FreeHostingCheck(
            is_free_hosting=True,
            platform_domain=platform_domain,
            platform_name=platform_name,
            category=category,
            category_label_vi=cat_vi,
            abuse_suspected=True,
            risk_delta=36 if not is_tunnel else 44,
            matched_brand_in_slug=None,
            matched_lures=lures,
            explanation_vi=(
                f"Cảnh báo lạm dụng {platform_name}: Trang lưu trữ miễn phí chứa từ khóa yêu cầu đăng nhập/xác thực nhạy cảm "
                f"({', '.join(lures)}). Hãy kiểm tra kỹ trước khi nhập bất kỳ thông tin nào."
            ),
        )

    if is_tunnel and sensitive_forms_count > 0:
        return FreeHostingCheck(
            is_free_hosting=True,
            platform_domain=platform_domain,
            platform_name=platform_name,
            category=category,
            category_label_vi=cat_vi,
            abuse_suspected=True,
            risk_delta=38,
            matched_lures=lures,
            explanation_vi=(
                f"Cảnh báo đường hầm tạm thời ({platform_name}) có chứa biểu mẫu đòi mật khẩu/OTP — "
                "kẻ gian thường dùng tunnel miễn phí để dựng trang giả chớp nhoáng tránh danh sách đen."
            ),
        )

    # Trang sạch bình thường trên hosting miễn phí (blog, portfolio, dự án học tập) -> 0 phạt điểm!
    return FreeHostingCheck(
        is_free_hosting=True,
        platform_domain=platform_domain,
        platform_name=platform_name,
        category=category,
        category_label_vi=cat_vi,
        abuse_suspected=False,
        risk_delta=0,
        matched_lures=lures,
        explanation_vi=(
            f"Trang được lưu trữ trên {platform_name} ({cat_vi}). "
            "Chưa thấy dấu hiệu giả mạo thương hiệu hay yêu cầu OTP/mật khẩu đáng ngờ."
        ),
    )
