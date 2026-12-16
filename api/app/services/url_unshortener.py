"""
Dịch vụ giải nén link rút gọn & truy vết chuỗi chuyển hướng (Redirect Tracer):
- Theo dõi tối đa `max_hops` bước chuyển hướng HTTP (301/302/303/307/308)
- Kiểm tra chống SSRF ở MỌI bước chuyển hướng (chặn kỹ thuật SSRF Redirect Bypass)
- Chỉ đọc header (HEAD hoặc streaming GET) để tránh tải dữ liệu độc hại về máy chủ
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

import httpx
from bs4 import BeautifulSoup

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


# Danh sách tham số theo dõi quảng cáo phổ biến cần tách khi tạo "Link Sạch" (Cấp 20)
TRACKING_QUERY_PARAMS = {
    "fbclid",
    "gclid",
    "dclid",
    "gbraid",
    "wbraid",
    "msclkid",
    "yclid",
    "twclid",
    "ttclid",
    "igshid",
    "igsh",
    "si",
    "spm",
    "mc_cid",
    "mc_eid",
    "mkt_tok",
    "ref",
    "ref_src",
    "ref_url",
    "vero_id",
    "oly_anon_id",
    "oly_enc_id",
    "__tn__",
    "_hsenc",
    "_hsmi",
    "s_cid",
}

META_REFRESH_RE = re.compile(
    r"""<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]+content\s*=\s*["'][^"']*url\s*=\s*([^"'>\s]+)""",
    re.IGNORECASE,
)
JS_REDIRECT_RE = re.compile(
    r"""(?:window\.location(?:\.href)?\s*=|location\.(?:replace|assign)\s*\()\s*["'](https?://[^"'<>]{4,500})["']""",
    re.IGNORECASE,
)


def strip_tracking_params(raw_url: str) -> tuple[str, list[str]]:
    """
    Cấp 20 — Xóa sạch tham số theo dõi quảng cáo (`fbclid`, `gclid`, `utm_*`, `igsh`, `si`, `ref`...)
    mà vẫn giữ nguyên 100% các tham số chức năng (`id`, `v`, `q`, `page`...).
    Trả về `(cleaned_url, stripped_param_names)`.
    """
    parts = urlsplit(raw_url)
    if not parts.query:
        return raw_url, []
    kept: list[tuple[str, str]] = []
    stripped: list[str] = []
    for k, v in parse_qsl(parts.query, keep_blank_values=True):
        kl = k.lower()
        if kl.startswith("utm_") or kl in TRACKING_QUERY_PARAMS:
            stripped.append(k)
        else:
            kept.append((k, v))
    if not stripped:
        return raw_url, []
    clean_query = urlencode(kept, doseq=True)
    cleaned = urlunsplit((parts.scheme, parts.netloc, parts.path, clean_query, parts.fragment))
    return cleaned, list(dict.fromkeys(stripped))


def extract_html_client_redirect(
    html_snippet: str,
    base_url: str,
    *,
    content_length: int | None = None,
    is_truncated: bool = False,
) -> tuple[str | None, str | None]:
    """
    Phát hiện chuyển hướng ẩn trong HTML nhỏ (`<meta http-equiv="refresh">` bất kể thứ tự thuộc tính
    hoặc `window.location` / `location.replace`).
    Chống báo nhầm (P2-4): chỉ kích hoạt JS redirect khi TOÀN TRANG thực sự nhỏ hơn <= 25 KB!
    """
    if not html_snippet:
        return None, None
    # 1. Kiểm tra <meta http-equiv="refresh"> bằng BeautifulSoup (bắt đúng mọi thứ tự content/http-equiv)
    if "refresh" in html_snippet.lower():
        try:
            soup = BeautifulSoup(html_snippet, "html.parser")
            for meta in soup.find_all("meta"):
                if str(meta.get("http-equiv") or "").strip().lower() == "refresh":
                    content_val = str(meta.get("content") or "")
                    m_url = re.search(r"url\s*=\s*([^;'\">\s]+|'[^']+'|\"[^\"]+\")", content_val, flags=re.IGNORECASE)
                    if m_url:
                        target = m_url.group(1).strip().strip("'\"")
                        if target:
                            return urljoin(base_url, target), "meta_refresh"
        except Exception:
            pass
    m_meta = META_REFRESH_RE.search(html_snippet)
    if m_meta:
        target = m_meta.group(1).strip().strip("'\"")
        if target:
            return urljoin(base_url, target), "meta_refresh"
    # 2. Chỉ bắt JS redirect nếu TOÀN TRANG HTML thực sự ngắn (<= 25 KB, không bị cắt giữa chừng!)
    is_small_page = (
        not is_truncated
        and (content_length is None or content_length <= 25_000)
        and len(html_snippet) <= 25_000
    )
    if is_small_page:
        m_js = JS_REDIRECT_RE.search(html_snippet)
        if m_js:
            target = m_js.group(1).strip()
            if target and target.rstrip("/") != base_url.rstrip("/"):
                return target, "js_redirect"
    return None, None


@dataclass
class TraceResult:
    final_parsed: ParsedUrl
    hops: list[RedirectHop]
    was_shortened: bool
    ssrf_redirect_blocked: bool = False
    ssrf_block_reason: str | None = None
    connection_error: str | None = None
    final_response_headers: dict[str, str] = field(default_factory=dict)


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
    final_response_headers: dict[str, str] = {}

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
            client_redirect_kind: str | None = None

            try:
                resp = await client.head(current.normalized_url)
                status_code = resp.status_code
                location_header = resp.headers.get("location")
                final_response_headers = {k.lower(): v[:300] for k, v in resp.headers.items()}

                # Nếu HEAD bị chặn HOẶC trả 200 text/html (cần đọc phần đầu HTML bắt meta-refresh / JS redirect — Cấp 20)
                ctype = (resp.headers.get("content-type") or "").lower()
                need_get_peek = status_code in (400, 403, 405, 406, 501) or (
                    status_code == 200 and ("html" in ctype or is_short)
                )
                if need_get_peek and not location_header:
                    async with client.stream("GET", current.normalized_url) as get_resp:
                        status_code = get_resp.status_code
                        location_header = get_resp.headers.get("location")
                        final_response_headers = {k.lower(): v[:300] for k, v in get_resp.headers.items()}
                        if status_code == 200 and not location_header:
                            get_ctype = (get_resp.headers.get("content-type") or "").lower()
                            if "html" in get_ctype or not get_ctype:
                                cl_header = get_resp.headers.get("content-length")
                                declared_len: int | None = None
                                if cl_header and cl_header.isdigit():
                                    declared_len = int(cl_header)
                                chunks: list[bytes] = []
                                total_read = 0
                                peek_truncated = False
                                async for chunk in get_resp.aiter_bytes():
                                    chunks.append(chunk)
                                    total_read += len(chunk)
                                    if total_read > 25_500:
                                        peek_truncated = True
                                        break
                                snippet = b"".join(chunks)[:26_000].decode("utf-8", errors="ignore")
                                redir_url, redir_kind = extract_html_client_redirect(
                                    snippet,
                                    current.normalized_url,
                                    content_length=declared_len,
                                    is_truncated=peek_truncated,
                                )
                                if redir_url:
                                    location_header = redir_url
                                    client_redirect_kind = redir_kind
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

            is_redirect_hop = bool(
                location_header and (status_code in REDIRECT_STATUSES or client_redirect_kind is not None)
            )
            if client_redirect_kind == "meta_refresh":
                hop_note = "Phát hiện chuyển hướng ẩn bằng thẻ HTML <meta http-equiv='refresh'>."
                was_shortened = True
            elif client_redirect_kind == "js_redirect":
                hop_note = "Phát hiện chuyển hướng ẩn bằng JavaScript (window.location)."
                was_shortened = True
            elif status_code in REDIRECT_STATUSES and location_header:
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

            if not is_redirect_hop or not location_header:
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
            if step == limit:
                hops.append(
                    RedirectHop(
                        step=step + 1,
                        url=current.normalized_url,
                        defanged_url=current.defanged_url,
                        status_code=None,
                        is_shortener=is_shortener_domain(
                            current.registered_domain, current.ascii_host
                        ),
                        note=f"Đạt giới hạn {limit} bước chuyển hướng tối đa.",
                    )
                )

    return TraceResult(
        final_parsed=current,
        hops=hops,
        was_shortened=was_shortened,
        ssrf_redirect_blocked=ssrf_blocked,
        ssrf_block_reason=ssrf_reason,
        connection_error=conn_error,
        final_response_headers=final_response_headers,
    )
