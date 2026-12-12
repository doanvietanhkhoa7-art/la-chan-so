"""
Dịch vụ giải nén link rút gọn & truy vết chuỗi chuyển hướng (Redirect Tracer):
- Theo dõi tối đa `max_hops` bước chuyển hướng HTTP (301/302/303/307/308)
- Kiểm tra chống SSRF ở MỌI bước chuyển hướng (chặn kỹ thuật SSRF Redirect Bypass)
- Chỉ đọc header (HEAD hoặc streaming GET) để tránh tải dữ liệu độc hại về máy chủ
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urljoin

import httpx

from app.core.config import settings
from app.core.security import (
    InvalidUrlError,
    ParsedUrl,
    UnsafeTargetError,
    defang_url,
    normalize_url,
    resolve_and_validate_host,
)
from app.models.schemas import RedirectHop

SHORTENER_DOMAINS = {
    "bit.ly",
    "bitly.com",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "v.gd",
    "buff.ly",
    "cutt.ly",
    "rb.gy",
    "tiny.cc",
    "shorturl.at",
    "rebrand.ly",
    "lnkd.in",
    "fb.me",
    "youtu.be",
    "s.net.vn",
    "bom.so",
    "by.com.vn",
    "byvn.net",
    "rutgon.com.vn",
    "s.shopee.vn",
    "shp.ee",
    "vt.tiktok.com",
    "vm.tiktok.com",
}

REDIRECT_STATUSES = {301, 302, 303, 307, 308}

BROWSER_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36 LaChanSo-Scanner/1.0"
)


@dataclass
class TraceResult:
    final_parsed: ParsedUrl
    hops: list[RedirectHop]
    was_shortened: bool
    ssrf_redirect_blocked: bool = False
    ssrf_block_reason: str | None = None
    connection_error: str | None = None


def is_shortener_domain(registered_domain: str, ascii_host: str) -> bool:
    return (
        registered_domain.lower() in SHORTENER_DOMAINS
        or ascii_host.lower() in SHORTENER_DOMAINS
    )


async def trace_redirects(
    initial_parsed: ParsedUrl,
    dns_resolved: bool,
    max_hops: int | None = None,
) -> TraceResult:
    """
    Truy vết chuỗi chuyển hướng an toàn.
    Nếu DNS ban đầu không phân giải được, trả về 1 hop duy nhất mà không cố kết nối HTTP.
    """
    limit = max_hops if max_hops is not None else settings.max_redirect_hops
    was_shortened = is_shortener_domain(
        initial_parsed.registered_domain, initial_parsed.ascii_host
    )

    if not dns_resolved:
        return TraceResult(
            final_parsed=initial_parsed,
            hops=[
                RedirectHop(
                    step=1,
                    url=initial_parsed.normalized_url,
                    defanged_url=initial_parsed.defanged_url,
                    status_code=None,
                    is_shortener=was_shortened,
                    note="Không kết nối HTTP do tên miền chưa phân giải được DNS.",
                )
            ],
            was_shortened=was_shortened,
        )

    hops: list[RedirectHop] = []
    current = initial_parsed
    visited: set[str] = set()
    ssrf_blocked = False
    ssrf_reason: str | None = None
    conn_error: str | None = None

    timeout = httpx.Timeout(settings.http_timeout_seconds, connect=4.5)
    headers = {
        "User-Agent": BROWSER_USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "vi-VN,vi;q=0.9,en-US;q=0.8,en;q=0.7",
    }

    async with httpx.AsyncClient(
        follow_redirects=False,
        timeout=timeout,
        headers=headers,
        verify=True,
    ) as client:
        for step in range(1, limit + 1):
            is_short = is_shortener_domain(current.registered_domain, current.ascii_host)
            if is_short:
                was_shortened = True

            if current.normalized_url in visited:
                hops.append(
                    RedirectHop(
                        step=step,
                        url=current.normalized_url,
                        defanged_url=current.defanged_url,
                        status_code=None,
                        is_shortener=is_short,
                        note="Phát hiện vòng lặp chuyển hướng (Redirect Loop).",
                    )
                )
                break
            visited.add(current.normalized_url)

            status_code: int | None = None
            location_header: str | None = None
            hop_note: str | None = None

            try:
                resp = await client.head(current.normalized_url)
                status_code = resp.status_code
                location_header = resp.headers.get("location")

                # Một số server/WAF chặn HEAD => thử GET streaming chỉ đọc header
                if status_code in (400, 403, 405, 406, 501):
                    async with client.stream("GET", current.normalized_url) as get_resp:
                        status_code = get_resp.status_code
                        location_header = get_resp.headers.get("location")
            except httpx.ConnectError as exc:
                err_str = str(exc)
                if "CERTIFICATE" in err_str.upper() or "SSL" in err_str.upper():
                    hop_note = "Kết nối HTTPS bị từ chối do lỗi chứng chỉ SSL/TLS."
                else:
                    hop_note = "Không thể thiết lập kết nối tới máy chủ đích."
                conn_error = hop_note
            except httpx.TimeoutException:
                hop_note = "Hết thời gian chờ phản hồi từ máy chủ."
                conn_error = hop_note
            except httpx.HTTPError as exc:
                hop_note = f"Lỗi kết nối HTTP: {type(exc).__name__}"
                conn_error = hop_note

            if status_code in REDIRECT_STATUSES and location_header:
                hop_note = f"Chuyển hướng (HTTP {status_code})."
            elif status_code is not None and hop_note is None:
                hop_note = f"Trang đích phản hồi HTTP {status_code}."

            hops.append(
                RedirectHop(
                    step=step,
                    url=current.normalized_url,
                    defanged_url=current.defanged_url,
                    status_code=status_code,
                    is_shortener=is_short,
                    note=hop_note,
                )
            )

            if status_code not in REDIRECT_STATUSES or not location_header:
                break

            next_raw = urljoin(current.normalized_url, location_header.strip())
            try:
                next_parsed = normalize_url(next_raw)
                next_ips, next_dns_err = await resolve_and_validate_host(
                    next_parsed.ascii_host
                )
            except UnsafeTargetError as exc:
                ssrf_blocked = True
                ssrf_reason = str(exc)
                hops.append(
                    RedirectHop(
                        step=step + 1,
                        url=next_raw,
                        defanged_url=defang_url(next_raw),
                        status_code=None,
                        is_shortener=False,
                        note=f"BỊ CHẶN CHỐNG SSRF: {exc}",
                    )
                )
                break
            except InvalidUrlError as exc:
                hops.append(
                    RedirectHop(
                        step=step + 1,
                        url=next_raw,
                        defanged_url=defang_url(next_raw),
                        status_code=None,
                        is_shortener=False,
                        note=f"Chuyển hướng tới giao thức/URL không hợp lệ: {exc}",
                    )
                )
                break

            current = next_parsed
            if next_dns_err or not next_ips:
                hops.append(
                    RedirectHop(
                        step=step + 1,
                        url=current.normalized_url,
                        defanged_url=current.defanged_url,
                        status_code=None,
                        is_shortener=is_shortener_domain(
                            current.registered_domain, current.ascii_host
                        ),
                        note=next_dns_err or "Không phân giải được DNS tại bước chuyển hướng.",
                    )
                )
                break

    return TraceResult(
        final_parsed=current,
        hops=hops,
        was_shortened=was_shortened,
        ssrf_redirect_blocked=ssrf_blocked,
        ssrf_block_reason=ssrf_reason,
        connection_error=conn_error,
    )
