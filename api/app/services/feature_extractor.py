"""
Bộ Trích xuất 37 Đặc trưng URL & Giải phẫu Đường link Trực quan (Cấp 2):
- Thiết kế dạng mô-đun độc lập, xuất vector số học chuẩn hóa (37 đặc trưng)
  để tái sử dụng trực tiếp cho pipeline huấn luyện Học máy (LightGBM/XGBoost) ở Cấp 6.
- Kết hợp Động cơ Chống Giả mạo Thương hiệu Việt (`brand_detector.py`)
  và bộ quy tắc Heuristic minh bạch để phát hiện link Zero-day chưa vào blacklist.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

import tldextract

from app.core.security import ParsedUrl
from app.models.schemas import (
    BrandImpersonationInfo,
    Level2AnalysisResult,
    RiskFactor,
    UrlAnatomySegment,
)
from app.services.brand_detector import (
    HIGH_RISK_TLDS,
    TRUSTED_VN_INSTITUTIONAL_SUFFIXES,
    VN_PHISHING_KEYWORDS,
    BrandDetectionResult,
    detect_brand_impersonation,
)
from app.services.url_unshortener import is_shortener_domain

_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

SUSPICIOUS_FILE_EXTENSIONS = (
    ".apk", ".exe", ".msi", ".scr", ".bat", ".cmd", ".vbs", ".ps1",
    ".jar", ".iso", ".dmg", ".zip", ".rar", ".7z",
)

# Danh sách 37 tên đặc trưng cố định (chuẩn ML feature schema cho Cấp 6)
FEATURE_NAMES: tuple[str, ...] = (
    # Nhóm A: Cấu trúc & Độ dài (10)
    "url_length",
    "hostname_length",
    "registered_domain_length",
    "sld_length",
    "subdomain_length",
    "subdomain_depth",
    "path_length",
    "path_depth",
    "query_length",
    "query_param_count",
    # Nhóm B: Ký tự & Shannon Entropy (9)
    "dot_count",
    "hyphen_count_host",
    "digit_count_host",
    "digit_ratio_sld",
    "special_char_count_url",
    "hostname_entropy",
    "url_entropy",
    "hex_encoded_ratio",
    "has_double_slash_in_path",
    # Nhóm C: Tấn công Ký tự, Homograph & Giao thức (7)
    "is_https",
    "is_ip_literal",
    "is_punycode",
    "has_mixed_script_homograph",
    "has_embedded_credentials",
    "has_non_standard_port",
    "is_shortener_domain",
    # Nhóm D: TLD & Ngữ nghĩa Phishing Việt Nam (6)
    "is_high_risk_tld",
    "is_trusted_vn_institutional_tld",
    "vn_phishing_keyword_count",
    "has_suspicious_file_extension",
    "has_brand_in_subdomain",
    "has_brand_in_path",
    # Nhóm E: Giả mạo Thương hiệu Việt (5)
    "brand_impersonation_score",
    "brand_similarity_max",
    "brand_edit_distance_min",
    "has_combosquatting",
    "has_tld_swap_impersonation",
)


def shannon_entropy(text: str) -> float:
    """Tính Shannon Entropy (bit/ký tự) để nhận diện tên miền sinh ngẫu nhiên (DGA)."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    entropy = 0.0
    for c in counts.values():
        p = c / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def _has_mixed_script(unicode_host: str) -> bool:
    """Phát hiện trộn lẫn ký tự Latin với Cyrillic/Greek trong cùng hostname."""
    has_latin = False
    has_non_latin_alpha = False
    for ch in unicode_host:
        if not ch.isalpha():
            continue
        code = ord(ch)
        if ("a" <= ch.lower() <= "z") or (0x00C0 <= code <= 0x024F) or (0x1E00 <= code <= 0x1EFF):
            has_latin = True
        else:
            has_non_latin_alpha = True
    return has_latin and has_non_latin_alpha


def _count_vn_phishing_keywords(parsed: ParsedUrl) -> list[str]:
    text = f"{parsed.ascii_host} {parsed.path} {parsed.query}".lower()
    tokens = set(re.split(r"[^a-z0-9]+", text))
    compact_host_path = re.sub(r"[^a-z0-9]", "", f"{parsed.ascii_host}{parsed.path}".lower())
    matched: list[str] = []
    for kw in sorted(VN_PHISHING_KEYWORDS):
        if kw in tokens or (len(kw) >= 6 and kw in compact_host_path):
            matched.append(kw)
    return matched


def _detect_suspicious_file_ext(path: str) -> str | None:
    lower_path = path.lower().rstrip("/")
    for ext in SUSPICIOUS_FILE_EXTENSIONS:
        if lower_path.endswith(ext):
            return ext
    return None


@dataclass
class Level2Evaluation:
    analysis: Level2AnalysisResult
    heuristic_score: int
    factors: list[RiskFactor]
    brand_result: BrandDetectionResult


def build_url_anatomy(
    parsed: ParsedUrl,
    subdomain: str,
    sld: str,
    tld: str,
    brand: BrandDetectionResult,
    high_risk_tld: bool,
    suspicious_ext: str | None,
    matched_keywords: list[str],
) -> list[UrlAnatomySegment]:
    """Tách URL thành các phân đoạn trực quan kèm màu sắc rủi ro và giải thích tiếng Việt."""
    segments: list[UrlAnatomySegment] = []

    # 1. Giao thức (Scheme)
    segments.append(
        UrlAnatomySegment(
            part="scheme",
            label_vi="Giao thức",
            value=f"{parsed.scheme}://",
            status="safe" if parsed.scheme == "https" else "warning",
            note=(
                "Kết nối có mã hóa HTTPS."
                if parsed.scheme == "https"
                else "HTTP không mã hóa — dữ liệu dễ bị nghe lén!"
            ),
        )
    )

    # 2. Subdomain (nếu có)
    if subdomain:
        if brand.has_brand_in_subdomain:
            sub_status = "danger"
            sub_note = (
                f"NGUY HIỂM: Đặt tên {brand.impersonated_brand_name} vào phần phụ để đánh lừa mắt nhìn!"
            )
        elif subdomain.count(".") >= 2:
            sub_status = "warning"
            sub_note = f"Phần phụ có tới {subdomain.count('.') + 1} tầng — thường dùng để làm rối địa chỉ."
        else:
            sub_status = "neutral"
            sub_note = "Phần tên miền phụ (nằm trước tên miền gốc)."
        segments.append(
            UrlAnatomySegment(
                part="subdomain",
                label_vi="Phần phụ (Subdomain)",
                value=f"{subdomain}.",
                status=sub_status,
                note=sub_note,
            )
        )

    # 3. Tên miền chính (SLD hoặc IP)
    if parsed.is_ip_literal:
        sld_status = "danger"
        sld_note = "Dùng trực tiếp địa chỉ IP thay vì tên miền chính thức."
    elif brand.is_official:
        sld_status = "safe"
        sld_note = f"Tên miền chính chủ xác thực của {brand.official_brand_name}."
    elif brand.is_impersonation and not brand.has_brand_in_subdomain and not brand.has_brand_in_path:
        sld_status = "danger"
        sld_note = brand.explanation_vi or "Tên miền nghi vấn giả mạo thương hiệu!"
    elif parsed.is_punycode:
        sld_status = "danger"
        sld_note = f"Tên miền mã hóa Punycode (hiển thị: {parsed.unicode_host}) — nguy cơ tấn công đồng tự."
    elif sld.count("-") >= 3:
        sld_status = "warning"
        sld_note = "Tên miền chứa nhiều dấu gạch ngang bất thường."
    else:
        sld_status = "neutral"
        sld_note = "Tên miền chính (chủ sở hữu thực sự của trang web)."

    segments.append(
        UrlAnatomySegment(
            part="sld",
            label_vi="Tên miền thật (SLD)",
            value=parsed.ascii_host if parsed.is_ip_literal else sld,
            status=sld_status,
            note=sld_note,
        )
    )

    # 4. Đuôi tên miền (TLD)
    if tld and not parsed.is_ip_literal:
        if tld in {"invalid", "test", "example"}:
            tld_status = "neutral"
            tld_note = f"Đuôi tên miền dành riêng theo chuẩn RFC 2606 ('.{tld}' — dùng cho Phòng Lab mô phỏng an toàn, không tồn tại ngoài Internet)."
        elif any(f".{tld}".endswith(s) for s in TRUSTED_VN_INSTITUTIONAL_SUFFIXES):
            tld_status = "safe"
            tld_note = "Đuôi tên miền cơ quan/giáo dục kiểm duyệt chặt tại Việt Nam."
        elif high_risk_tld:
            tld_status = "warning" if not brand.is_impersonation else "danger"
            tld_note = f"Đuôi '.{tld}' giá rẻ, thường bị tội phạm mạng lạm dụng tạo trang lừa đảo."
        else:
            tld_status = "neutral"
            tld_note = f"Đuôi tên miền mở rộng '.{tld}'."
        segments.append(
            UrlAnatomySegment(
                part="tld",
                label_vi="Đuôi miền (TLD)",
                value=f".{tld}",
                status=tld_status,
                note=tld_note,
            )
        )

    # 5. Cổng kết nối lạ (Port)
    if parsed.port and parsed.port not in (80, 443):
        segments.append(
            UrlAnatomySegment(
                part="port",
                label_vi="Cổng (Port)",
                value=f":{parsed.port}",
                status="warning",
                note=f"Sử dụng cổng không tiêu chuẩn (:{parsed.port}).",
            )
        )

    # 6. Đường dẫn (Path)
    if parsed.path and parsed.path != "/":
        if suspicious_ext:
            path_status = "danger"
            path_note = f"CẢNH BÁO: Đường dẫn trỏ trực tiếp tới tệp cài đặt/nén nguy hiểm ({suspicious_ext})!"
        elif brand.has_brand_in_path:
            path_status = "danger"
            path_note = f"Đường dẫn chứa tên {brand.impersonated_brand_name} trên tên miền lạ."
        elif len(matched_keywords) >= 2 and not brand.is_official:
            path_status = "warning"
            path_note = f"Đường dẫn chứa nhiều từ khóa nhạy cảm ({', '.join(matched_keywords[:4])})."
        else:
            path_status = "neutral"
            path_note = "Đường dẫn tới trang con trên máy chủ."
        segments.append(
            UrlAnatomySegment(
                part="path",
                label_vi="Đường dẫn (Path)",
                value=parsed.path,
                status=path_status,
                note=path_note,
            )
        )

    # 7. Tham số ẩn (Query)
    if parsed.query:
        q_status = "warning" if (len(parsed.query) > 90 or "http" in parsed.query.lower()) else "neutral"
        q_note = (
            "Tham số dài hoặc có chứa đường link chuyển tiếp bên trong."
            if q_status == "warning"
            else "Tham số truy vấn đi kèm URL."
        )
        segments.append(
            UrlAnatomySegment(
                part="query",
                label_vi="Tham số (Query)",
                value=f"?{parsed.query[:80]}{'...' if len(parsed.query) > 80 else ''}",
                status=q_status,
                note=q_note,
            )
        )

    return segments


def analyze_url_level2(parsed: ParsedUrl) -> Level2Evaluation:
    """
    Trích xuất đủ 37 đặc trưng chuẩn ML + chạy Động cơ Chống Giả mạo Thương hiệu Việt
    + tính điểm Heuristic Tầng 2 (0–100) độc lập hoàn toàn với Blacklist.
    """
    brand = detect_brand_impersonation(parsed)

    ext = _TLD_EXTRACTOR(parsed.ascii_host)
    subdomain = (ext.subdomain or "").lower()
    sld = (ext.domain or "").lower() if not parsed.is_ip_literal else parsed.ascii_host
    tld = (ext.suffix or "").lower() if not parsed.is_ip_literal else ""
    # Chuẩn hóa đuôi thử nghiệm RFC 2606 (.invalid / .test / .example) không nằm trong PSL công cộng
    if not parsed.is_ip_literal and not tld and "." in parsed.ascii_host:
        raw_parts = parsed.ascii_host.lower().rsplit(".", 1)
        if raw_parts[1] in ("invalid", "test", "example"):
            left_parts = raw_parts[0].rsplit(".", 1)
            if len(left_parts) == 2:
                subdomain, sld = left_parts[0], left_parts[1]
            else:
                subdomain, sld = "", left_parts[0]
            tld = raw_parts[1]
    top_tld = tld.split(".")[-1] if tld else ""

    url = parsed.normalized_url
    host = parsed.ascii_host
    reg = parsed.registered_domain

    # Trích xuất 37 đặc trưng chuẩn hóa
    sub_depth = len([p for p in subdomain.split(".") if p]) if subdomain else 0
    path_depth = len([p for p in parsed.path.split("/") if p])
    query_params = [p for p in parsed.query.split("&") if p] if parsed.query else []

    digit_count_host = sum(ch.isdigit() for ch in host)
    digit_ratio_sld = round(sum(ch.isdigit() for ch in sld) / max(len(sld), 1), 4)
    special_chars = sum(url.count(c) for c in ("@", "?", "=", "%", "_", "~", "!", "$", "&"))
    hex_matches = re.findall(r"%[0-9a-fA-F]{2}", url)
    hex_ratio = round((len(hex_matches) * 3) / max(len(url), 1), 4)
    has_double_slash = "//" in parsed.path or "//" in parsed.query

    host_entropy = shannon_entropy(host)
    url_entropy = shannon_entropy(url)
    mixed_script = _has_mixed_script(parsed.unicode_host) or brand.has_homoglyph_match
    non_std_port = bool(parsed.port and parsed.port not in (80, 443))
    shortener = is_shortener_domain(reg, host)
    high_risk_tld = top_tld in HIGH_RISK_TLDS
    trusted_vn_inst = any(reg.endswith(s) for s in TRUSTED_VN_INSTITUTIONAL_SUFFIXES)

    matched_keywords = _count_vn_phishing_keywords(parsed)
    suspicious_ext = _detect_suspicious_file_ext(parsed.path)

    features: dict[str, int | float] = {
        # Nhóm A (10)
        "url_length": len(url),
        "hostname_length": len(host),
        "registered_domain_length": len(reg),
        "sld_length": len(sld),
        "subdomain_length": len(subdomain),
        "subdomain_depth": sub_depth,
        "path_length": len(parsed.path),
        "path_depth": path_depth,
        "query_length": len(parsed.query),
        "query_param_count": len(query_params),
        # Nhóm B (9)
        "dot_count": host.count("."),
        "hyphen_count_host": host.count("-"),
        "digit_count_host": digit_count_host,
        "digit_ratio_sld": digit_ratio_sld,
        "special_char_count_url": special_chars,
        "hostname_entropy": host_entropy,
        "url_entropy": url_entropy,
        "hex_encoded_ratio": hex_ratio,
        "has_double_slash_in_path": int(has_double_slash),
        # Nhóm C (7)
        "is_https": int(parsed.scheme == "https"),
        "is_ip_literal": int(parsed.is_ip_literal),
        "is_punycode": int(parsed.is_punycode),
        "has_mixed_script_homograph": int(mixed_script),
        "has_embedded_credentials": int(parsed.has_embedded_credentials),
        "has_non_standard_port": int(non_std_port),
        "is_shortener_domain": int(shortener),
        # Nhóm D (6)
        "is_high_risk_tld": int(high_risk_tld),
        "is_trusted_vn_institutional_tld": int(trusted_vn_inst),
        "vn_phishing_keyword_count": len(matched_keywords),
        "has_suspicious_file_extension": int(suspicious_ext is not None),
        "has_brand_in_subdomain": int(brand.has_brand_in_subdomain),
        "has_brand_in_path": int(brand.has_brand_in_path),
        # Nhóm E (5)
        "brand_impersonation_score": round(brand.confidence, 3),
        "brand_similarity_max": round(brand.similarity, 3),
        "brand_edit_distance_min": brand.min_edit_distance if brand.min_edit_distance < 99 else 10,
        "has_combosquatting": int(brand.has_combosquatting),
        "has_tld_swap_impersonation": int(brand.has_tld_swap),
    }

    # Tính điểm Heuristic Tầng 2 (0–100) độc lập Blacklist + giải thích tiếng Việt
    h_score = 0
    factors: list[RiskFactor] = []

    if brand.is_impersonation:
        brand_points = int(round(brand.confidence * 72))
        if high_risk_tld:
            brand_points += 12
        if len(matched_keywords) >= 1:
            brand_points += 8
        brand_points = min(brand_points, 85)
        h_score += brand_points
        factors.append(
            RiskFactor(
                code=f"BRAND_IMPERSONATION_{(brand.technique or 'DETECTED').upper()}",
                severity="danger",
                score_delta=brand_points,
                title=f"Tầng 2 — {brand.technique_label_vi}: {brand.impersonated_brand_name}",
                explanation=brand.explanation_vi or "Phát hiện giả mạo thương hiệu Việt Nam.",
            )
        )

    if suspicious_ext and not brand.is_official and not trusted_vn_inst:
        pts = 40 if suspicious_ext in (".apk", ".exe", ".msi", ".scr", ".bat", ".ps1") else 22
        h_score += pts
        factors.append(
            RiskFactor(
                code="SUSPICIOUS_EXECUTABLE_DOWNLOAD",
                severity="danger" if pts >= 35 else "warning",
                score_delta=pts,
                title=f"Đường dẫn trỏ trực tiếp tới tệp cài đặt '{suspicious_ext}'",
                explanation=(
                    f"Chiêu thức lừa đảo phổ biến tại Việt Nam là dụ người dùng cài tệp '{suspicious_ext}' "
                    "(như giả mạo ứng dụng VNeID/Tổng cục Thuế) để chiếm quyền điều khiển điện thoại."
                ),
            )
        )

    # Đuôi tên miền rủi ro cao kết hợp ngữ cảnh
    if high_risk_tld and not brand.is_official and not trusted_vn_inst:
        if brand.is_impersonation or len(matched_keywords) >= 1 or features["hyphen_count_host"] >= 2:
            pts = 18
            h_score += pts
            factors.append(
                RiskFactor(
                    code="HIGH_RISK_TLD_WITH_LURE",
                    severity="warning",
                    score_delta=pts,
                    title=f"Đuôi tên miền rủi ro cao '.{top_tld}' kèm tín hiệu dụ dỗ",
                    explanation=(
                        f"Đuôi '.{top_tld}' có chi phí đăng ký rất rẻ và thường bị tội phạm mạng sử dụng "
                        "cho các trang lừa đảo ngắn ngày (Zero-day)."
                    ),
                )
            )
        else:
            pts = 8
            h_score += pts
            factors.append(
                RiskFactor(
                    code="HIGH_RISK_TLD",
                    severity="info",
                    score_delta=pts,
                    title=f"Sử dụng đuôi tên miền mở rộng nhạy cảm '.{top_tld}'",
                    explanation=f"Đuôi '.{top_tld}' thường có tỷ lệ lừa đảo cao hơn các đuôi truyền thống như .vn, .com.",
                )
            )

    # Từ khóa dụ dỗ tiếng Việt / Phishing trên miền không chính chủ
    if len(matched_keywords) >= 2 and not brand.is_official and not trusted_vn_inst:
        pts = min(28, 10 + (len(matched_keywords) - 1) * 7)
        h_score += pts
        factors.append(
            RiskFactor(
                code="VN_PHISHING_KEYWORDS",
                severity="warning" if pts < 22 else "danger",
                score_delta=pts,
                title=f"Chứa {len(matched_keywords)} từ khóa dụ dỗ/khẩn cấp trong URL",
                explanation=(
                    f"Phát hiện các từ khóa đặc trưng kịch bản lừa đảo: {', '.join(matched_keywords[:5])}."
                ),
            )
        )
    elif len(matched_keywords) == 1 and not brand.is_official and not trusted_vn_inst and (
        high_risk_tld or features["hyphen_count_host"] >= 2 or sub_depth >= 2
    ):
        pts = 10
        h_score += pts
        factors.append(
            RiskFactor(
                code="SINGLE_PHISHING_KEYWORD_SUSPICIOUS_HOST",
                severity="info",
                score_delta=pts,
                title=f"Chứa từ khóa nhạy cảm '{matched_keywords[0]}' trên tên miền đáng ngờ",
                explanation="Kết hợp từ khóa nhạy cảm với cấu trúc tên miền bất thường.",
            )
        )

    # Cấu trúc subdomain sâu + nhiều gạch ngang (thủ thuật làm rối thanh địa chỉ điện thoại)
    if sub_depth >= 3 and not brand.is_official and not trusted_vn_inst:
        pts = 18
        h_score += pts
        factors.append(
            RiskFactor(
                code="DEEP_SUBDOMAIN_OBFUSCATION",
                severity="warning",
                score_delta=pts,
                title=f"Cấu trúc phần phụ sâu bất thường ({sub_depth} tầng subdomain)",
                explanation="URL có quá nhiều tầng subdomain nhằm đẩy tên miền thật ra khỏi màn hình điện thoại.",
            )
        )

    if features["hyphen_count_host"] >= 3 and not brand.is_official and not trusted_vn_inst:
        pts = 14
        h_score += pts
        factors.append(
            RiskFactor(
                code="EXCESSIVE_HYPHENS",
                severity="warning",
                score_delta=pts,
                title=f"Tên miền chứa nhiều dấu gạch ngang ({features['hyphen_count_host']} dấu '-')",
                explanation="Trang lừa đảo thường nối nhiều từ khóa bằng dấu '-' trong tên miền.",
            )
        )

    # Shannon Entropy cao bất thường (nghi vấn DGA / tên miền sinh tự động)
    if host_entropy >= 4.15 and len(sld) >= 12 and not brand.is_official and not trusted_vn_inst:
        pts = 18
        h_score += pts
        factors.append(
            RiskFactor(
                code="HIGH_HOSTNAME_ENTROPY",
                severity="warning",
                score_delta=pts,
                title=f"Độ hỗn loạn ký tự tên miền cao (Entropy = {host_entropy:.2f})",
                explanation="Tên miền có chuỗi ký tự ngẫu nhiên bất thường (dấu hiệu tên miền tự sinh DGA).",
            )
        )

    if parsed.has_embedded_credentials:
        h_score += 35

    if parsed.is_ip_literal:
        h_score += 35

    if parsed.is_punycode or mixed_script:
        h_score += 28

    if non_std_port and not brand.is_official:
        pts = 15
        h_score += pts
        factors.append(
            RiskFactor(
                code="NON_STANDARD_PORT",
                severity="warning",
                score_delta=pts,
                title=f"Sử dụng cổng mạng lạ (:{parsed.port})",
                explanation="Website chính thống thường chạy trên cổng chuẩn 80 hoặc 443.",
            )
        )

    if trusted_vn_inst and not brand.is_official:
        h_score = 0
        factors.insert(
            0,
            RiskFactor(
                code="TRUSTED_VN_INSTITUTIONAL_DOMAIN",
                severity="positive",
                score_delta=0,
                title=f"Tên miền cơ quan / giáo dục Việt Nam được quản lý chặt ({reg})",
                explanation=(
                    "Tên miền thuộc nhóm .gov.vn / .edu.vn / .ac.vn / .org.vn do cơ quan nhà nước "
                    "hoặc tổ chức giáo dục Việt Nam đăng ký và xác thực pháp lý."
                ),
            ),
        )

    if brand.is_official:
        h_score = 0

    h_score = max(0, min(100, h_score))

    anatomy = build_url_anatomy(
        parsed=parsed,
        subdomain=subdomain,
        sld=sld,
        tld=tld,
        brand=brand,
        high_risk_tld=high_risk_tld,
        suspicious_ext=suspicious_ext,
        matched_keywords=matched_keywords,
    )

    brand_info = BrandImpersonationInfo(
        detected=brand.is_impersonation,
        brand_id=brand.impersonated_brand_id,
        brand_name=brand.impersonated_brand_name,
        brand_category=brand.impersonated_brand_category,
        official_domains=list(brand.official_domains),
        technique=brand.technique,
        technique_label_vi=brand.technique_label_vi,
        confidence=round(brand.confidence, 3),
        similarity=round(brand.similarity, 3),
        min_edit_distance=brand.min_edit_distance if brand.min_edit_distance < 99 else None,
        explanation_vi=brand.explanation_vi,
    )

    analysis = Level2AnalysisResult(
        feature_count=len(features),
        heuristic_score=h_score,
        matched_phishing_keywords=matched_keywords,
        suspicious_file_extension=suspicious_ext,
        high_risk_tld=high_risk_tld,
        hostname_entropy=host_entropy,
        brand_impersonation=brand_info,
        url_anatomy=anatomy,
        feature_vector=features,
    )

    return Level2Evaluation(
        analysis=analysis,
        heuristic_score=h_score,
        factors=factors,
        brand_result=brand,
    )
