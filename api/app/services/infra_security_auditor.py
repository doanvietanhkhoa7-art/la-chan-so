"""
Cấp 18, Cấp 19 & Cấp 20 — Kiểm toán Hạ tầng Mạng, Vệ sinh Bảo mật Website & Lịch sử Lưu trữ:
- Cấp 18: Tra cứu Quốc gia máy chủ (IP Geo), Nhà mạng/ASN và bản ghi NameServer (NS) qua DoH + ipwho.is (0đ, cache RAM).
- Cấp 19: Chấm điểm 6 HTTP Security Headers (`A+ → F`) & kiểm toán chống giả mạo email (`SPF / DMARC`) qua DoH (< 500ms).
- Cấp 20: Tra cứu lịch sử tồn tại Website trên Internet Archive (`Wayback Machine`) để tăng độ tin cậy tên miền lâu năm.
"""

from __future__ import annotations

import asyncio
import re
from typing import Any

import httpx

from app.core.config import settings
from app.models.schemas import (
    EmailAuthInfo,
    InfraProfileInfo,
    SecurityHeadersInfo,
    WaybackHistoryInfo,
)

# Bộ nhớ đệm nhẹ trong RAM (giới hạn 512 mục để bảo vệ RAM Render Free 512 MB)
_IP_GEO_CACHE: dict[str, dict[str, Any]] = {}
_DOH_CACHE: dict[tuple[str, str], list[str]] = {}
_WAYBACK_CACHE: dict[str, WaybackHistoryInfo] = {}
_MAX_CACHE = 512

COUNTRY_VI_MAP: dict[str, str] = {
    "VN": "Việt Nam",
    "US": "Hoa Kỳ",
    "SG": "Singapore",
    "JP": "Nhật Bản",
    "KR": "Hàn Quốc",
    "CN": "Trung Quốc",
    "HK": "Hồng Kông",
    "TW": "Đài Loan",
    "RU": "Nga",
    "DE": "Đức",
    "NL": "Hà Lan",
    "GB": "Vương quốc Anh",
    "FR": "Pháp",
    "AU": "Úc",
    "CA": "Canada",
    "IN": "Ấn Độ",
    "ID": "Indonesia",
    "TH": "Thái Lan",
    "MY": "Malaysia",
    "FI": "Phần Lan",
    "IE": "Ireland",
}


def _country_flag(code: str | None) -> str:
    if not code or len(code) != 2 or not code.isalpha():
        return "🌐"
    return "".join(chr(0x1F1E6 + ord(ch) - ord("A")) for ch in code.upper())


def _trim_cache(cache: dict) -> None:
    if len(cache) > _MAX_CACHE:
        for k in list(cache.keys())[: _MAX_CACHE // 4]:
            cache.pop(k, None)


# ==================== DNS-over-HTTPS (Cấp 18 NS & Cấp 19 SPF/DMARC) ====================

async def query_doh_records(
    name: str,
    record_type: str,
    *,
    timeout_s: float = 2.2,
) -> list[str] | None:
    """
    Truy vấn DNS-over-HTTPS siêu nhẹ (`cloudflare-dns.com` -> dự phòng `dns.google`).
    Chống đầu độc cache (P2-5): trả về `None` nếu lỗi mạng/HTTP != 200 (KHÔNG ghi vào `_DOH_CACHE`!);
    chỉ cache khi thực sự nhận được phản hồi DNS hợp lệ HTTP 200.
    """
    clean_name = (name or "").strip().lower().rstrip(".")
    rtype = record_type.upper().strip()
    if not clean_name or clean_name.endswith(".invalid") or clean_name in {"localhost"}:
        return []

    cache_key = (clean_name, rtype)
    if cache_key in _DOH_CACHE:
        return list(_DOH_CACHE[cache_key])

    endpoints = (
        f"https://cloudflare-dns.com/dns-query?name={clean_name}&type={rtype}",
        f"https://dns.google/resolve?name={clean_name}&type={rtype}",
    )
    records: list[str] = []
    got_valid_response = False
    async with httpx.AsyncClient(timeout=timeout_s) as client:
        for ep in endpoints:
            try:
                resp = await client.get(ep, headers={"Accept": "application/dns-json"})
                if resp.status_code != 200:
                    continue
                data = resp.json()
                got_valid_response = True
                answers = data.get("Answer") or []
                for ans in answers:
                    val = str(ans.get("data") or "").strip()
                    if val:
                        # Gỡ dấu ngoặc kép bao quanh TXT record
                        if rtype == "TXT":
                            val = val.replace('" "', "").strip('"')
                        elif rtype == "NS":
                            val = val.rstrip(".").lower()
                        records.append(val)
                break
            except Exception:
                continue

    if not got_valid_response:
        return None

    deduped = list(dict.fromkeys(records))
    _trim_cache(_DOH_CACHE)
    _DOH_CACHE[cache_key] = deduped
    return list(deduped)


# ==================== CẤP 18: QUỐC GIA MÁY CHỦ, ASN & NAMESERVER ====================

async def inspect_ip_infrastructure(
    *,
    primary_ip: str | None,
    registered_domain: str,
    is_ip_literal: bool,
) -> InfraProfileInfo:
    """Tra cứu Quốc gia máy chủ, Nhà mạng ASN và NameServer (NS) song song trong < 1,5s."""
    if not getattr(settings, "infra_enrichment_enabled", True):
        return InfraProfileInfo(available=False)

    if registered_domain.endswith(".invalid"):
        return InfraProfileInfo(
            available=False,
            nameservers=[],
            note_vi="Tên miền mô phỏng nội bộ (.invalid) không có hạ tầng công khai.",
        )

    async def _fetch_geo() -> dict[str, Any]:
        if not primary_ip:
            return {}
        if primary_ip in _IP_GEO_CACHE:
            return dict(_IP_GEO_CACHE[primary_ip])
        try:
            async with httpx.AsyncClient(timeout=2.4) as client:
                resp = await client.get(
                    f"https://ipwho.is/{primary_ip}",
                    headers={"User-Agent": "LaChanSo-InfraInspector/1.2"},
                )
                if resp.status_code == 200:
                    j = resp.json()
                    if j.get("success") is not False and (j.get("country_code") or j.get("connection")):
                        conn = j.get("connection") or {}
                        out = {
                            "country_code": str(j.get("country_code") or "").upper() or None,
                            "country_name": str(j.get("country") or "") or None,
                            "city": str(j.get("city") or "") or None,
                            "asn": f"AS{conn['asn']}" if conn.get("asn") else None,
                            "asn_org": str(conn.get("org") or conn.get("isp") or "") or None,
                        }
                        _trim_cache(_IP_GEO_CACHE)
                        _IP_GEO_CACHE[primary_ip] = out
                        return out
        except Exception:
            pass
        return {}

    async def _fetch_ns() -> list[str]:
        if is_ip_literal or not registered_domain:
            return []
        ns = await query_doh_records(registered_domain, "NS", timeout_s=2.0)
        return (ns or [])[:4]

    geo, nameservers = await asyncio.gather(_fetch_geo(), _fetch_ns())
    cc = geo.get("country_code")
    cname_en = geo.get("country_name")
    cname_vi = COUNTRY_VI_MAP.get(cc, cname_en) if cc else cname_en
    flag = _country_flag(cc) if cc else None
    country_display = f"{flag} {cname_vi} ({cc})" if (cc and cname_vi) else (cname_vi or None)

    available = bool(country_display or geo.get("asn") or nameservers)
    return InfraProfileInfo(
        available=available,
        primary_ip=primary_ip,
        country_code=cc,
        country_name=cname_vi,
        country_display=country_display,
        city=geo.get("city"),
        asn=geo.get("asn"),
        asn_org=geo.get("asn_org"),
        nameservers=nameservers,
    )


# ==================== CẤP 19A: ĐIỂM BẢO MẬT HTTP HEADERS (A+ → F) ====================

def grade_security_headers(raw_headers: dict[str, str] | None) -> SecurityHeadersInfo:
    """Chấm điểm 6 tiêu chuẩn HTTP Security Headers (A+ → F) hoàn toàn tức thì (< 1ms)."""
    if not raw_headers:
        return SecurityHeadersInfo(available=False, grade="N/A", score=0, summary_vi="Chưa thu thập được HTTP response headers.")

    hdrs = {k.lower().strip(): str(v).strip() for k, v in raw_headers.items()}
    csp_val = hdrs.get("content-security-policy", "")
    has_frame_ancestors = "frame-ancestors" in csp_val.lower()

    checks: list[tuple[str, bool, int]] = [
        ("Strict-Transport-Security (HSTS)", bool(hdrs.get("strict-transport-security")), 22),
        ("Content-Security-Policy (CSP)", bool(csp_val), 24),
        ("X-Frame-Options (Chống Clickjacking)", bool(hdrs.get("x-frame-options")) or has_frame_ancestors, 18),
        ("X-Content-Type-Options (nosniff)", "nosniff" in hdrs.get("x-content-type-options", "").lower(), 14),
        ("Referrer-Policy", bool(hdrs.get("referrer-policy")), 12),
        ("Permissions-Policy", bool(hdrs.get("permissions-policy") or hdrs.get("feature-policy")), 10),
    ]

    score = 0
    present: list[str] = []
    missing: list[str] = []
    for name, ok, pts in checks:
        if ok:
            score += pts
            present.append(name)
        else:
            missing.append(name)

    if score >= 92:
        grade = "A+"
        summary = "Hạ tầng bảo mật trình duyệt rất chặt chẽ (đạt gần như đầy đủ chuẩn OWASP)."
    elif score >= 80:
        grade = "A"
        summary = "Cấu hình HTTP Security Headers tốt, bảo vệ mạnh chống nhúng ẩn & nghe lén."
    elif score >= 65:
        grade = "B"
        summary = "Cấu hình bảo mật mức khá — còn thiếu một vài header nâng cao."
    elif score >= 45:
        grade = "C"
        summary = "Cấu hình bảo mật ở mức trung bình — thiếu nhiều lớp bảo vệ trình duyệt."
    elif score >= 25:
        grade = "D"
        summary = "Cấu hình bảo mật yếu — thiếu phần lớn HTTP Security Headers chuẩn."
    else:
        grade = "F"
        summary = "Thiếu hầu hết lớp bảo vệ HTTP Security Headers (thường thấy ở trang dựng vội hoặc hệ thống cũ)."

    return SecurityHeadersInfo(
        available=True,
        grade=grade,
        score=score,
        present_headers=present,
        missing_headers=missing,
        summary_vi=summary,
    )


# ==================== CẤP 19B: KIỂM TOÁN CHỐNG GIẢ MẠO EMAIL (SPF / DMARC) ====================

async def inspect_email_auth(
    registered_domain: str,
    is_ip_literal: bool,
) -> EmailAuthInfo:
    """Kiểm tra bản ghi DNS TXT (`SPF`) và `_dmarc` (`DMARC`) song song trong < 400ms."""
    if not getattr(settings, "infra_enrichment_enabled", True):
        return EmailAuthInfo(available=False)
    if is_ip_literal or not registered_domain or registered_domain.endswith(".invalid"):
        return EmailAuthInfo(available=False, summary_vi="Không áp dụng cho IP hoặc tên miền mô phỏng.")

    txt_records, dmarc_records = await asyncio.gather(
        query_doh_records(registered_domain, "TXT", timeout_s=2.0),
        query_doh_records(f"_dmarc.{registered_domain}", "TXT", timeout_s=2.0),
    )

    if txt_records is None and dmarc_records is None:
        return EmailAuthInfo(
            available=False,
            summary_vi="Tạm chưa truy vấn được bản ghi DNS SPF/DMARC (mất kết nối DoH tạm thời).",
        )

    txt_list = txt_records or []
    dmarc_list = dmarc_records or []
    spf_rec = next((r for r in txt_list if r.lower().startswith("v=spf1")), None)
    dmarc_rec = next((r for r in dmarc_list if r.lower().startswith("v=dmarc1")), None)

    dmarc_policy: str | None = None
    if dmarc_rec:
        m = re.search(r"\bp\s*=\s*(reject|quarantine|none)\b", dmarc_rec, flags=re.IGNORECASE)
        if m:
            dmarc_policy = m.group(1).lower()

    has_spf = spf_rec is not None
    has_dmarc = dmarc_rec is not None

    if has_spf and dmarc_policy in ("reject", "quarantine"):
        status = "strong"
        summary = f"Chống giả mạo email tốt (có SPF & DMARC p={dmarc_policy})."
    elif has_spf or has_dmarc:
        status = "partial"
        if has_spf and not has_dmarc:
            summary = "Có SPF nhưng thiếu DMARC — kẻ gian vẫn có thể giả mạo email tên miền này."
        elif dmarc_policy == "none":
            summary = "Có DMARC nhưng đang ở chế độ giám sát (p=none), chưa chặn thư giả mạo."
        else:
            summary = "Cấu hình xác thực email chỉ đạt một phần."
    else:
        status = "weak"
        summary = "Chưa có SPF & DMARC — tên miền thiếu lớp bảo vệ chống giả mạo email."

    return EmailAuthInfo(
        available=True,
        has_spf=has_spf,
        has_dmarc=has_dmarc,
        dmarc_policy=dmarc_policy,
        spoofing_protection=status,
        summary_vi=summary,
    )


# ==================== CẤP 20: LỊCH SỬ TỒN TẠI (WAYBACK MACHINE) ====================

async def inspect_wayback_history(
    registered_domain: str,
    is_ip_literal: bool,
) -> WaybackHistoryInfo:
    """Tra cứu năm lưu trữ đầu tiên trên Internet Archive (Wayback Machine — 0đ, không cần API key)."""
    if not getattr(settings, "infra_enrichment_enabled", True):
        return WaybackHistoryInfo(available=False)
    if is_ip_literal or not registered_domain or registered_domain.endswith(".invalid"):
        return WaybackHistoryInfo(available=False)

    dom = registered_domain.lower().strip(".")
    if dom in _WAYBACK_CACHE:
        return _WAYBACK_CACHE[dom]

    url = (
        f"https://web.archive.org/cdx/search/cdx?url={dom}"
        "&output=json&limit=1&fl=timestamp&filter=statuscode:200&collapse=timestamp:4"
    )
    cacheable = False
    info = WaybackHistoryInfo(
        available=False,
        has_history=False,
        summary_vi="Tạm chưa kết nối được Internet Archive (Wayback Machine).",
    )
    try:
        async with httpx.AsyncClient(timeout=2.6) as client:
            resp = await client.get(url, headers={"User-Agent": "LaChanSo-WaybackCheck/1.2"})
            if resp.status_code == 200:
                cacheable = True
                info = WaybackHistoryInfo(
                    available=True,
                    has_history=False,
                    summary_vi="Chưa ghi nhận bản lưu lịch sử trên Internet Archive (Wayback Machine).",
                )
                rows = resp.json()
                if isinstance(rows, list) and len(rows) >= 2 and rows[1]:
                    ts = str(rows[1][0])
                    if len(ts) >= 8 and ts[:8].isdigit():
                        year = int(ts[:4])
                        date_str = f"{ts[0:4]}-{ts[4:6]}-{ts[6:8]}"
                        info = WaybackHistoryInfo(
                            available=True,
                            has_history=True,
                            first_archived_year=year,
                            first_archived_date=date_str,
                            archive_url=f"https://web.archive.org/web/{ts}/{dom}",
                            summary_vi=f"Đã tồn tại trên Internet Archive từ năm {year} (bản lưu đầu: {date_str}).",
                        )
    except Exception:
        cacheable = False

    if cacheable:
        _trim_cache(_WAYBACK_CACHE)
        _WAYBACK_CACHE[dom] = info
    return info
