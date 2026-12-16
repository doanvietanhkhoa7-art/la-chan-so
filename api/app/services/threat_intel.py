"""
Dịch vụ Tình báo Mối đe dọa Tầng 1 (Multi-Source Threat Intelligence):
- Nguồn miễn phí chạy thật không cần API key:
  1. OpenPhish Community Feed (URL phishing đang hoạt động)
  2. URLhaus Online Feed / abuse.ch (URL phát tán mã độc trực tuyến)
  3. Demo STEM Lab Threats (mẫu mô phỏng đuôi .invalid an toàn theo RFC 2606)
- Danh sách Bảo chứng Chính chủ Việt Nam & Quốc tế (`vn_official_whitelist.json`)
- Đầu cắm mở rộng sẵn sàng cho Google Safe Browsing v4 & VirusTotal v3 (khi có key trong `.env`)
"""

from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

import httpx

from app.core.config import settings
from app.db.database import (
    get_feed_summary,
    query_ct_alert_match,
    query_threat_matches,
    replace_feed_entries,
    update_feed_error,
)
from app.models.schemas import FeedItemStatus, FeedStatusResponse, ThreatIntelResult, ThreatSourceStatus
from app.services.free_hosting_detector import is_public_multitenant_host

OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
PHISHING_ARMY_FEED_URL = "https://phishing.army/download/phishing_army_blocklist.txt"

_OFFICIAL_WHITELIST_CACHE: dict[str, str] | None = None

# Tên miền chính thức chính xác theo hostname (KHÔNG wildcard tên miền chia sẻ như *.onrender.com!)
OFFICIAL_EXACT_HOSTS: dict[str, str] = {
    "la-chan-so.onrender.com": "Hệ thống Lá Chắn Số (Dự án STEM ViSEF 2027)",
    "lachanso.io.vn": "Hệ thống Lá Chắn Số (Dự án STEM ViSEF 2027)",
    "lachanso.vn": "Hệ thống Lá Chắn Số (Dự án STEM ViSEF 2027)",
}


def load_official_whitelist() -> dict[str, str]:
    """Hợp nhất danh sách chính chủ từ vn_brands_registry.json (244 thương hiệu) và vn_official_whitelist.json."""
    global _OFFICIAL_WHITELIST_CACHE
    if _OFFICIAL_WHITELIST_CACHE is not None:
        return _OFFICIAL_WHITELIST_CACHE

    merged: dict[str, str] = {}

    legacy_path = settings.data_dir / "vn_official_whitelist.json"
    if legacy_path.exists():
        data = json.loads(legacy_path.read_text(encoding="utf-8"))
        for k, v in data.get("domains", {}).items():
            merged[k.lower()] = str(v)

    registry_path = settings.data_dir / "vn_brands_registry.json"
    if registry_path.exists():
        reg = json.loads(registry_path.read_text(encoding="utf-8"))
        for brand in reg.get("brands", []):
            brand_name = str(brand["name"])
            for dom in brand.get("official_domains", []):
                merged[str(dom).lower()] = brand_name

    _OFFICIAL_WHITELIST_CACHE = merged
    return _OFFICIAL_WHITELIST_CACHE


def seed_demo_threats() -> int:
    """Nạp 3 mẫu mô phỏng đuôi .invalid an toàn vào SQLite để phục vụ kiểm thử & demo."""
    path = settings.data_dir / "demo_test_threats.json"
    if not path.exists():
        return 0
    data = json.loads(path.read_text(encoding="utf-8"))
    entries: list[tuple[str, str, str, str]] = []
    for item in data.get("entries", []):
        entries.append(
            (
                str(item["url"]).strip().lower(),
                str(item["hostname"]).strip().lower(),
                str(item.get("category", "demo")),
                str(item.get("note", "")),
            )
        )
    return replace_feed_entries(
        source="demo_lab",
        entries=entries,
        status="ok",
        detail="Mẫu mô phỏng an toàn đuôi .invalid (RFC 2606) để kiểm thử cảnh báo.",
    )


def _parse_plain_url_feed(
    text: str, category: str, max_entries: int = 15000
) -> list[tuple[str, str, str, str]]:
    entries: list[tuple[str, str, str, str]] = []
    seen: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if not (line.startswith("http://") or line.startswith("https://")):
            continue
        lower_url = line.lower()
        if lower_url in seen:
            continue
        parts = urlsplit(lower_url)
        host = (parts.hostname or "").strip().lower()
        if not host:
            continue
        seen.add(lower_url)
        entries.append((lower_url, host, category, ""))
        if len(entries) >= max_entries:
            break
    return entries


def _parse_domain_blocklist_feed(
    text: str, category: str, max_entries: int = 160000
) -> list[tuple[str, str, str, str]]:
    """Đọc danh sách tên miền chuẩn (1 domain/dòng, bỏ qua dòng chú thích '#')."""
    entries: list[tuple[str, str, str, str]] = []
    seen: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip().lower()
        if not line or line.startswith("#") or " " in line or "." not in line:
            continue
        if line in seen:
            continue
        seen.add(line)
        entries.append((f"https://{line}", line, category, ""))
        if len(entries) >= max_entries:
            break
    return entries


async def sync_remote_feeds() -> FeedStatusResponse:
    """Tải và cập nhật mới nhất OpenPhish + Phishing Army vào SQLite."""
    seed_demo_threats()

    headers = {"User-Agent": "LaChanSo-STEM-ThreatSync/1.0"}
    async with httpx.AsyncClient(
        follow_redirects=True, timeout=25.0, headers=headers
    ) as client:
        # 1. OpenPhish (Full URLs)
        try:
            resp = await client.get(OPENPHISH_FEED_URL)
            if resp.status_code == 200 and resp.text.strip():
                entries = _parse_plain_url_feed(resp.text, category="phishing")
                replace_feed_entries(
                    source="openphish",
                    entries=entries,
                    status="ok",
                    detail=f"Đồng bộ thành công {len(entries):,} URL phishing từ OpenPhish.",
                )
            else:
                update_feed_error("openphish", f"OpenPhish trả về HTTP {resp.status_code}.")
        except Exception as exc:
            update_feed_error("openphish", f"Không thể tải OpenPhish: {type(exc).__name__}.")

        # 2. Phishing Army (Tổng hợp PhishTank, CERT.PL, urlscan.io, PhishStats...)
        try:
            resp = await client.get(PHISHING_ARMY_FEED_URL)
            if resp.status_code == 200 and resp.text.strip():
                entries = _parse_domain_blocklist_feed(resp.text, category="phishing")
                replace_feed_entries(
                    source="phishing_army",
                    entries=entries,
                    status="ok",
                    detail=(
                        f"Đồng bộ thành công {len(entries):,} tên miền lừa đảo "
                        "(tổng hợp PhishTank, CERT.PL, urlscan.io, PhishStats)."
                    ),
                )
            else:
                update_feed_error(
                    "phishing_army", f"Phishing Army trả về HTTP {resp.status_code}."
                )
        except Exception as exc:
            update_feed_error(
                "phishing_army", f"Không thể tải Phishing Army: {type(exc).__name__}."
            )

    return get_feeds_status()


def needs_feed_sync() -> bool:
    """Kiểm tra xem OpenPhish/Phishing Army có cần đồng bộ mới không."""
    _, feeds = get_feed_summary()
    by_source = {f["source"]: f for f in feeds}
    cutoff = datetime.now(timezone.utc) - timedelta(
        minutes=settings.feed_sync_stale_minutes
    )
    for src in ("openphish", "phishing_army"):
        meta = by_source.get(src)
        if not meta or meta["entry_count"] == 0 or not meta["last_synced_at"]:
            return True
        try:
            last_dt = datetime.fromisoformat(meta["last_synced_at"])
            if last_dt < cutoff:
                return True
        except ValueError:
            return True
    return False


def get_feeds_status() -> FeedStatusResponse:
    total, rows = get_feed_summary()
    feeds = [
        FeedItemStatus(
            source=r["source"],
            entry_count=r["entry_count"],
            last_synced_at=r["last_synced_at"],
            status=r["status"],
            detail=r["detail"],
        )
        for r in rows
    ]
    return FeedStatusResponse(
        total_entries=total,
        feeds=feeds,
        optional_apis={
            "google_safe_browsing": bool(settings.google_safe_browsing_api_key.strip()),
            "virustotal": bool(settings.virustotal_api_key.strip()),
        },
    )


async def _check_google_safe_browsing(urls: list[str]) -> ThreatSourceStatus:
    api_key = settings.google_safe_browsing_api_key.strip()
    if not api_key:
        return ThreatSourceStatus(
            source="Google Safe Browsing",
            status="unconfigured",
            detail="Chưa cấu hình API key (tùy chọn bổ sung trong api/.env).",
        )

    endpoint = (
        f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
    )
    payload = {
        "client": {"clientId": "lachanso-stem", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": u} for u in urls[:5]],
        },
    }
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(endpoint, json=payload)
        if resp.status_code != 200:
            return ThreatSourceStatus(
                source="Google Safe Browsing",
                status="error",
                detail=f"Lỗi API (HTTP {resp.status_code}).",
            )
        data = resp.json()
        matches = data.get("matches", [])
        if matches:
            threat_types = sorted({m.get("threatType", "THREAT") for m in matches})
            return ThreatSourceStatus(
                source="Google Safe Browsing",
                status="malicious",
                detail=f"Phát hiện mối đe dọa: {', '.join(threat_types)}.",
            )
        return ThreatSourceStatus(
            source="Google Safe Browsing",
            status="clean",
            detail="Không ghi nhận trong danh sách cảnh báo Google Safe Browsing.",
        )
    except Exception as exc:
        return ThreatSourceStatus(
            source="Google Safe Browsing",
            status="error",
            detail=f"Không thể kết nối Google Safe Browsing ({type(exc).__name__}).",
        )


async def _check_virustotal(final_url: str) -> ThreatSourceStatus:
    api_key = settings.virustotal_api_key.strip()
    if not api_key:
        return ThreatSourceStatus(
            source="VirusTotal",
            status="unconfigured",
            detail="Chưa cấu hình API key (tùy chọn bổ sung trong api/.env).",
        )

    url_id = base64.urlsafe_b64encode(final_url.encode("utf-8")).decode("ascii").rstrip("=")
    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            resp = await client.get(endpoint, headers={"x-apikey": api_key})
        if resp.status_code == 404:
            return ThreatSourceStatus(
                source="VirusTotal",
                status="clean",
                detail="URL chưa có hồ sơ cảnh báo trước đó trên VirusTotal.",
            )
        if resp.status_code != 200:
            return ThreatSourceStatus(
                source="VirusTotal",
                status="error",
                detail=f"Lỗi API VirusTotal (HTTP {resp.status_code}).",
            )
        stats = (
            resp.json()
            .get("data", {})
            .get("attributes", {})
            .get("last_analysis_stats", {})
        )
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        if malicious >= 2 or (malicious >= 1 and suspicious >= 2):
            return ThreatSourceStatus(
                source="VirusTotal",
                status="malicious",
                detail=f"{malicious} hãng bảo mật đánh dấu ĐỘC HẠI ({suspicious} nghi ngờ).",
            )
        return ThreatSourceStatus(
            source="VirusTotal",
            status="clean",
            detail=f"Không đủ tín hiệu độc hại ({malicious} cảnh báo).",
        )
    except Exception as exc:
        return ThreatSourceStatus(
            source="VirusTotal",
            status="error",
            detail=f"Không thể kết nối VirusTotal ({type(exc).__name__}).",
        )


async def check_threat_intel(
    urls: list[str],
    hostnames: list[str],
    final_registered_domain: str,
    *,
    final_hostname: str | None = None,
    final_path: str = "",
) -> ThreatIntelResult:
    """Kiểm tra tổng hợp Tầng 1 trên cả nguồn cục bộ (SQLite) và API tùy chọn."""
    whitelist = load_official_whitelist()
    target_host = (final_hostname or "").strip().lower()
    target_path = final_path or ""
    if not target_host and urls:
        sp = urlsplit(urls[-1])
        target_host = (sp.hostname or "").strip().lower()
        if not target_path:
            target_path = sp.path or ""
    if not target_host and hostnames:
        target_host = (hostnames[-1] or "").strip().lower()

    # Chỉ đối chiếu OFFICIAL_EXACT_HOSTS trên hostname ĐÍCH CUỐI (không duyệt URL nguồn trước redirect!)
    exact_brand = OFFICIAL_EXACT_HOSTS.get(target_host) if target_host else None
    if exact_brand is not None:
        brand_name = exact_brand
    elif is_public_multitenant_host(target_host, target_path):
        # Chống bypass: sites.google.com, docs.google.com/forms, storage.googleapis.com, forms.office.com
        # KHÔNG được kế thừa danh sách chính chủ từ tên miền cha (google.com / office.com)!
        brand_name = None
    else:
        brand_name = whitelist.get(final_registered_domain.lower())
    is_whitelisted = brand_name is not None

    local_matches = query_threat_matches(urls=urls, hostnames=hostnames)
    matches_by_source = {m["source"]: m for m in local_matches}

    source_labels = [
        ("openphish", "OpenPhish Feed"),
        ("phishing_army", "Phishing Army (PhishTank · CERT.PL · urlscan)"),
        ("demo_lab", "Cơ sở Dữ liệu Cảnh báo Cục bộ"),
    ]

    sources_checked: list[ThreatSourceStatus] = []
    matched_sources: list[str] = []

    for src_key, display_name in source_labels:
        match = matches_by_source.get(src_key)
        if match:
            matched_sources.append(display_name)
            sources_checked.append(
                ThreatSourceStatus(
                    source=display_name,
                    status="malicious",
                    detail=match["note"],
                )
            )
        else:
            sources_checked.append(
                ThreatSourceStatus(
                    source=display_name,
                    status="clean",
                    detail="Không trùng khớp trong cơ sở dữ liệu cảnh báo.",
                )
            )

    # Cấp 11: Tra cứu Hàng đợi Cảnh báo sớm Certificate Transparency Logs (CT Logs)
    ct_match = None if is_whitelisted else query_ct_alert_match(hostnames)
    ct_source_label = "CT Logs Early-Warning (Cấp 11)"
    if ct_match:
        matched_sources.append(ct_source_label)
        sources_checked.append(
            ThreatSourceStatus(
                source=ct_source_label,
                status="malicious",
                detail=ct_match["note_vi"],
            )
        )
    else:
        sources_checked.append(
            ThreatSourceStatus(
                source=ct_source_label,
                status="clean",
                detail="Chưa ghi nhận trong hàng đợi cảnh báo sớm CT Logs (SSL mới phát hành).",
            )
        )

    # Kiểm tra thêm các API tùy chọn (nếu người dùng cấu hình key)
    gsb_status = await _check_google_safe_browsing(urls)
    sources_checked.append(gsb_status)
    if gsb_status.status == "malicious":
        matched_sources.append(gsb_status.source)

    vt_status = await _check_virustotal(urls[-1])
    sources_checked.append(vt_status)
    if vt_status.status == "malicious":
        matched_sources.append(vt_status.source)

    return ThreatIntelResult(
        is_malicious=len(matched_sources) > 0,
        is_official_whitelisted=is_whitelisted,
        official_brand_name=brand_name,
        matched_sources=matched_sources,
        sources_checked=sources_checked,
    )
