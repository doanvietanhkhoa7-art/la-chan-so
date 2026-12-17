"""
Hộp cát Trình duyệt Playwright Cách ly — Tầng 3 & Tầng 4 (Cấp 3–4):
- Chạy trình duyệt Chromium ẩn danh trong context cô lập dùng một lần, giải phóng 100% RAM trong khối `finally`
- Chống tấn công SSRF đa lớp trên TỪNG sub-request bên trong trang web (`context.route`)
- Chủ động tương tác an toàn vượt Cloaking (cuộn trang, chờ JS hẹn giờ, so sánh biến đổi DOM trước/sau)
- Thu thập đầy đủ: HTML DOM sau render, tất cả mã nguồn JS (inline + external), nhật ký gói tin mạng (HAR-lite),
  sự kiện ép tải tệp tin, và ảnh chụp màn hình an toàn Desktop (1280x720) + Mobile (390x844) nén WebP
- Hỗ trợ chế độ Phòng Lab Mô phỏng An toàn (`virtual_html`) chạy thực thi JS thật trong Chromium mà không mở kết nối ra ngoài
"""

from __future__ import annotations

import asyncio
import io
import socket
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import tldextract
from PIL import Image

try:
    from playwright.sync_api import Browser, Playwright, Route, sync_playwright
except ImportError:  # Chế độ máy chủ nhẹ (Render Free 512MB) không cài Playwright
    Browser = Any  # type: ignore[assignment,misc]
    Playwright = Any  # type: ignore[assignment,misc]
    Route = Any  # type: ignore[assignment,misc]
    sync_playwright = None  # type: ignore[assignment]

from app.core.config import settings
from app.core.security import (
    BLOCKED_HOSTNAME_SUFFIXES,
    BLOCKED_HOSTNAMES,
    defang_url,
    is_public_ip,
)
from app.services.code_auditor import DISCORD_WEBHOOK_RE, TELEGRAM_EXFIL_RE

_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())
_SANDBOX_SEMAPHORE = asyncio.Semaphore(2)

SANDBOX_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)

CHROMIUM_HARDENED_ARGS = [
    "--disable-gpu",
    "--disable-dev-shm-usage",
    "--disable-extensions",
    "--disable-background-networking",
    "--disable-sync",
    "--mute-audio",
    "--no-first-run",
    "--disable-default-apps",
    "--disable-features=TranslateUI",
]


@dataclass
class SandboxCapture:
    executed: bool = False
    duration_ms: int = 0
    browser_engine: str = "chromium"
    final_rendered_url: str = ""
    page_title: str = ""
    http_status: int | None = None
    response_headers: dict[str, str] = field(default_factory=dict)
    desktop_preview_path: str | None = None
    mobile_preview_path: str | None = None
    html_dom: str = ""
    scripts: list[dict[str, str]] = field(default_factory=list)
    network_requests: list[dict[str, Any]] = field(default_factory=list)
    blocked_downloads: list[dict[str, str]] = field(default_factory=list)
    ssrf_subrequests_blocked: int = 0
    cloaking_detected: bool = False
    cloaking_summary: str | None = None
    dom_mutation_delta: dict[str, int] = field(default_factory=dict)
    dom_bboxes: dict[str, dict[str, float]] = field(default_factory=dict)
    error: str | None = None


def _reg_domain(url: str) -> str:
    host = (urlsplit(url).hostname or "").lower()
    if not host:
        return ""
    ext = _TLD_EXTRACTOR(host)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return host


def _is_safe_public_host_cached(host: str, cache: dict[str, bool]) -> bool:
    h = host.lower().strip().rstrip(".")
    if not h:
        return False
    if h in cache:
        return cache[h]

    if h in BLOCKED_HOSTNAMES or any(h.endswith(s) for s in BLOCKED_HOSTNAME_SUFFIXES):
        cache[h] = False
        return False

    # Kiểm tra IP trực tiếp
    if is_public_ip(h):
        cache[h] = True
        return True
    try:
        import ipaddress

        ipaddress.ip_address(h.strip("[]"))
        # Là IP nhưng không public => chặn SSRF
        cache[h] = False
        return False
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(h, None, proto=socket.IPPROTO_TCP)
        if not infos:
            cache[h] = False
            return False
        for item in infos:
            if not is_public_ip(item[4][0]):
                cache[h] = False
                return False
        cache[h] = True
        return True
    except OSError:
        cache[h] = False
        return False


def _save_webp_screenshot(png_bytes: bytes, dest: Path, quality: int = 75) -> str | None:
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        with Image.open(io.BytesIO(png_bytes)) as img:
            rgb = img.convert("RGB")
            rgb.save(dest, format="WEBP", quality=quality, method=1)
        return str(dest)
    except Exception:
        return None


def cleanup_old_previews(max_files: int = 120) -> None:
    """Tự động dọn ảnh preview cũ nhất để không bao giờ đầy ổ đĩa VPS."""
    preview_dir = settings.previews_dir
    if not preview_dir.exists():
        return
    files = sorted(
        preview_dir.glob("*.webp"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    for stale in files[max_files:]:
        try:
            stale.unlink(missing_ok=True)
        except OSError:
            pass


def _launch_hardened_browser(p: Playwright) -> tuple[Browser, str]:
    """Tự động khởi chạy trình duyệt Chromium sẵn có (Chrome -> Edge -> Playwright bundled Chromium)."""
    attempts: list[tuple[str, dict[str, Any]]] = [
        ("chrome", {"channel": "chrome", "headless": True, "args": CHROMIUM_HARDENED_ARGS}),
        ("msedge", {"channel": "msedge", "headless": True, "args": CHROMIUM_HARDENED_ARGS}),
        ("chromium", {"headless": True, "args": CHROMIUM_HARDENED_ARGS + ["--no-sandbox"]}),
    ]
    last_err: Exception | None = None
    for engine_name, kwargs in attempts:
        try:
            browser = p.chromium.launch(**kwargs)
            return browser, engine_name
        except Exception as exc:
            last_err = exc
            continue
    raise RuntimeError(f"Không thể khởi chạy trình duyệt Hộp cát Playwright: {last_err}")


def _run_sandbox_sync(
    *,
    scan_id: str,
    target_url: str,
    target_registered_domain: str,
    virtual_html: str | None = None,
    probe_wait_ms: int = 1400,
) -> SandboxCapture:
    started = time.perf_counter()
    capture = SandboxCapture(final_rendered_url=target_url)
    if sync_playwright is None:
        capture.browser_engine = "disabled_low_ram"
        capture.error = (
            "Hộp cát Playwright đang tắt để tối ưu RAM máy chủ đám mây (gói 512MB) — "
            "hệ thống vẫn bảo vệ đầy đủ bằng Tầng 1, Học máy Zero-Day Tầng 2, AI Mã nguồn & XAI."
        )
        return capture
    dns_cache: dict[str, bool] = {}

    browser: Browser | None = None
    context = None
    page = None

    try:
        with sync_playwright() as p:
            browser, engine_name = _launch_hardened_browser(p)
            capture.browser_engine = engine_name

            context = browser.new_context(
                viewport={"width": 1280, "height": 720},
                user_agent=SANDBOX_USER_AGENT,
                locale="vi-VN",
                timezone_id="Asia/Ho_Chi_Minh",
                accept_downloads=False,
                ignore_https_errors=False,
                java_script_enabled=True,
            )
            page = context.new_page()
            page.set_default_timeout(settings.sandbox_timeout_ms)
            page.set_default_navigation_timeout(settings.sandbox_timeout_ms)

            # Nhật ký mạng (giới hạn 45 yêu cầu nổi bật) & danh sách URL JS ngoài để kiểm toán an toàn
            net_logs: list[dict[str, Any]] = []
            external_script_urls: list[str] = []
            seen_req_urls: set[str] = set()
            cross_origin_subreqs = 0
            external_hosts_seen: set[str] = set()

            def _record_request(method: str, url: str, rtype: str, status: int | None = None, blocked: bool = False) -> None:
                if len(net_logs) >= 45:
                    return
                if not url.startswith(("http://", "https://")):
                    return
                key = f"{method}:{url}"
                if key in seen_req_urls and status is None:
                    return
                seen_req_urls.add(key)

                req_dom = _reg_domain(url)
                cross_origin = bool(req_dom and target_registered_domain and req_dom != target_registered_domain)
                is_exfil = bool(TELEGRAM_EXFIL_RE.search(url) or DISCORD_WEBHOOK_RE.search(url))
                net_logs.append(
                    {
                        "method": method,
                        "raw_url": url[:320],
                        "defanged_url": defang_url(url[:220]),
                        "domain": req_dom,
                        "resource_type": rtype,
                        "status": status,
                        "is_cross_origin": cross_origin,
                        "is_suspicious": is_exfil or blocked,
                        "blocked": blocked,
                    }
                )

            def handle_route(route: Route) -> None:
                req = route.request
                req_url = req.url
                rtype = req.resource_type

                # Chế độ Phòng Lab Mô phỏng An toàn (không bao giờ gửi gói tin ra ngoài Internet!)
                if virtual_html is not None:
                    if req_url.rstrip("/") == target_url.rstrip("/"):
                        _record_request(req.method, req_url, rtype, status=200)
                        route.fulfill(
                            status=200,
                            content_type="text/html; charset=utf-8",
                            body=virtual_html,
                        )
                        return
                    if req_url.startswith(("data:", "blob:", "about:")):
                        route.continue_()
                        return
                    # Mọi request gọi ra ngoài từ trang Lab (vd: Telegram Bot / Discord Webhook / APK) đều được ghi nhận và CHẶN TẠI CHỖ!
                    _record_request(req.method, req_url, rtype, status=None, blocked=True)
                    if any(ext in req_url.lower() for ext in (".apk", ".exe", ".msi")):
                        capture.blocked_downloads.append(
                            {"filename": req_url.split("/")[-1], "url": req_url}
                        )
                    route.abort("blockedbyclient")
                    return

                # Chế độ Quét Website Thật — Kiểm tra chống SSRF trên TỪNG sub-request!
                if req_url.startswith(("data:", "blob:", "about:")):
                    route.continue_()
                    return

                if not req_url.startswith(("http://", "https://")):
                    capture.ssrf_subrequests_blocked += 1
                    route.abort("blockedbyclient")
                    return

                parts = urlsplit(req_url)
                host = (parts.hostname or "").lower()
                # Chặn stream video/âm thanh/websocket/font nặng để giữ thời gian quét 4–10s
                if rtype in ("media", "websocket", "eventsource", "font"):
                    route.abort("blockedbyclient")
                    return

                # Chặn tự động tải tệp thực thi nguy hiểm
                lower_path = (parts.path or "").lower()
                if any(lower_path.endswith(ext) for ext in (".apk", ".exe", ".msi", ".scr", ".bat", ".iso")):
                    capture.blocked_downloads.append(
                        {"filename": lower_path.split("/")[-1], "url": req_url}
                    )
                    _record_request(req.method, req_url, rtype, status=None, blocked=True)
                    route.abort("blockedbyclient")
                    return

                # Luôn bắt sớm gói tin nghi vấn gửi Telegram/Discord trước mọi tối ưu tốc độ
                is_exfil_target = bool(TELEGRAM_EXFIL_RE.search(req_url) or DISCORD_WEBHOOK_RE.search(req_url))

                # Giới hạn yêu cầu quảng cáo/tracking chéo miền trên các trang báo cực nặng TRƯỚC khi tra cứu DNS tốn thời gian
                nonlocal cross_origin_subreqs
                req_dom = _reg_domain(req_url)
                is_cross = bool(req_dom and target_registered_domain and req_dom != target_registered_domain)
                if is_cross and not is_exfil_target:
                    cross_origin_subreqs += 1
                    external_hosts_seen.add(host)
                    elapsed_s = time.perf_counter() - started
                    if (
                        (cross_origin_subreqs > 18 or len(external_hosts_seen) > 10 or elapsed_s > 6.5)
                        and rtype in ("image", "script", "fetch", "xhr", "other", "stylesheet")
                    ):
                        _record_request(req.method, req_url, rtype, status=None, blocked=False)
                        route.abort("blockedbyclient")
                        return

                if not _is_safe_public_host_cached(host, dns_cache):
                    capture.ssrf_subrequests_blocked += 1
                    _record_request(req.method, req_url, rtype, status=None, blocked=True)
                    route.abort("blockedbyclient")
                    return

                _record_request(req.method, req_url, rtype)
                route.continue_()

            def handle_response(response) -> None:
                # KHÔNG gọi response.text() bên trong callback đồng bộ để tránh deadlock Playwright!
                try:
                    req = response.request
                    r_url = response.url
                    status = response.status
                    for entry in reversed(net_logs):
                        if entry["raw_url"] == r_url[:320] and entry["status"] is None:
                            entry["status"] = status
                            break

                    cd = (response.headers.get("content-disposition") or "").lower()
                    if "attachment" in cd and any(
                        ext in cd for ext in (".apk", ".exe", ".msi", ".zip", ".scr")
                    ):
                        capture.blocked_downloads.append({"filename": cd[:120], "url": r_url})

                    if (
                        req.resource_type == "script"
                        and status == 200
                        and len(external_script_urls) < 4
                        and r_url.startswith(("http://", "https://"))
                        and r_url not in external_script_urls
                    ):
                        external_script_urls.append(r_url)
                except Exception:
                    pass

            def handle_download(download) -> None:
                try:
                    capture.blocked_downloads.append(
                        {
                            "filename": download.suggested_filename or "unknown_file",
                            "url": download.url,
                        }
                    )
                    download.cancel()
                except Exception:
                    pass

            context.route("**/*", handle_route)
            page.on("response", handle_response)
            page.on("download", handle_download)

            # 1. Truy cập trang mục tiêu
            resp = page.goto(
                target_url,
                wait_until="domcontentloaded",
                timeout=settings.sandbox_timeout_ms,
            )
            if resp is not None:
                capture.http_status = resp.status
                try:
                    capture.response_headers = {
                        str(k).lower(): str(v) for k, v in (resp.headers or {}).items()
                    }
                except Exception:
                    capture.response_headers = {}

            # 2. Chụp trạng thái DOM ban đầu (trước khi tương tác vượt Cloaking)
            def _snapshot_metrics() -> dict[str, Any]:
                return page.evaluate(
                    """() => ({
                        textLen: (document.body && document.body.innerText ? document.body.innerText.trim().length : 0),
                        formCount: document.querySelectorAll('form').length,
                        pwInputs: document.querySelectorAll('input[type="password"], input[name*="otp" i], input[id*="otp" i], input[placeholder*="otp" i]').length,
                        iframeCount: document.querySelectorAll('iframe').length,
                        url: window.location.href
                    })"""
                )

            initial_snap = _snapshot_metrics()

            # 3. Kịch bản Tương tác Tự nhiên An toàn (Active Behavioral Probing — vượt Cloaking trễ)
            try:
                page.evaluate("() => window.scrollTo(0, 500)")
                page.wait_for_timeout(max(400, probe_wait_ms // 2))
                page.evaluate("() => window.scrollTo(0, 0)")
                page.wait_for_timeout(max(400, probe_wait_ms // 2))
            except Exception:
                pass

            post_snap = _snapshot_metrics()
            capture.final_rendered_url = str(post_snap.get("url") or page.url or target_url)
            capture.page_title = (page.title() or "").strip()[:180]

            pw_delta = int(post_snap["pwInputs"]) - int(initial_snap["pwInputs"])
            form_delta = int(post_snap["formCount"]) - int(initial_snap["formCount"])
            text_delta = int(post_snap["textLen"]) - int(initial_snap["textLen"])
            capture.dom_mutation_delta = {
                "password_or_otp_inputs_added": pw_delta,
                "forms_added": form_delta,
                "text_chars_added": text_delta,
            }

            if pw_delta > 0:
                capture.cloaking_detected = True
                capture.cloaking_summary = (
                    f"Phát hiện tiêm động {pw_delta} ô nhập Mật khẩu/OTP sau {probe_wait_ms}ms "
                    "(kỹ thuật JS Cloaking nhằm che mắt bộ quét tĩnh)."
                )
            elif (
                str(post_snap.get("url") or "").rstrip("/")
                != str(initial_snap.get("url") or "").rstrip("/")
                and _reg_domain(str(post_snap.get("url") or ""))
                != _reg_domain(str(initial_snap.get("url") or ""))
            ):
                capture.cloaking_detected = True
                capture.cloaking_summary = (
                    f"Trang tự động chuyển hướng trễ bằng JavaScript sang tên miền khác "
                    f"('{_reg_domain(str(post_snap.get('url') or ''))}')."
                )

            # 4. Thu thập toàn bộ HTML DOM sau render & toàn bộ inline <script> (ưu tiên hoàn thành trước ảnh)
            try:
                capture.html_dom = (page.content() or "")[:400_000]
            except Exception:
                capture.html_dom = ""

            try:
                inline_scripts: list[str] = page.evaluate(
                    """() => Array.from(document.querySelectorAll('script:not([src])'))
                        .map(s => (s.textContent || '').trim())
                        .filter(Boolean)
                        .slice(0, 20)
                        .map(s => s.slice(0, 40000))"""
                )
            except Exception:
                inline_scripts = []

            scripts_collected: list[dict[str, str]] = [
                {"source": f"inline_script #{idx}", "content": code}
                for idx, code in enumerate(inline_scripts, start=1)
            ]
            # Ghi nhận thêm tham chiếu URL JS ngoài (tải bất đồng bộ ngoài vòng Playwright nếu cần)
            if external_script_urls and virtual_html is None:
                import httpx as _httpx

                with _httpx.Client(timeout=2.0, follow_redirects=False) as js_client:
                    for js_url in external_script_urls[:3]:
                        try:
                            js_host = (urlsplit(js_url).hostname or "").lower()
                            if not _is_safe_public_host_cached(js_host, dns_cache):
                                capture.ssrf_subrequests_blocked += 1
                                continue
                            with js_client.stream("GET", js_url) as jr:
                                if jr.status_code != 200:
                                    continue
                                chunks: list[bytes] = []
                                total_b = 0
                                too_big = False
                                for chunk in jr.iter_bytes():
                                    total_b += len(chunk)
                                    if total_b > 80_000:
                                        too_big = True
                                        break
                                    chunks.append(chunk)
                                if not too_big and chunks:
                                    js_txt = b"".join(chunks).decode("utf-8", errors="ignore")
                                    scripts_collected.append(
                                        {
                                            "source": f"external_js: {defang_url(js_url[:140])}",
                                            "content": js_txt[:60_000],
                                        }
                                    )
                        except Exception:
                            continue
            capture.scripts = scripts_collected
            capture.network_requests = net_logs
            capture.executed = True

            # Cấp 32: Trích xuất tọa độ thực (bounding box theo %) của các thành phần rủi ro trước khi chụp Desktop 1280x720
            try:
                capture.dom_bboxes = page.evaluate(
                    """() => {
                        const W = window.innerWidth || 1280;
                        const H = window.innerHeight || 720;
                        const toBox = (el) => {
                            if (!el) return null;
                            const r = el.getBoundingClientRect();
                            if (!r || r.width < 12 || r.height < 12 || r.bottom <= 0 || r.top >= H) return null;
                            const x = Math.max(0, r.left), y = Math.max(0, r.top);
                            const w = Math.min(W - x, r.width), h = Math.min(H - y, r.height);
                            return {
                                x_pct: +(x / W * 100).toFixed(1),
                                y_pct: +(y / H * 100).toFixed(1),
                                w_pct: +(w / W * 100).toFixed(1),
                                h_pct: +(h / H * 100).toFixed(1),
                            };
                        };
                        const out = {};
                        const pw = document.querySelector('input[type="password"], input[name*="otp" i], input[name*="cccd" i], input[name*="card" i]');
                        const formBox = toBox((pw && pw.closest('form')) || document.querySelector('form') || pw);
                        if (formBox) out.sensitive_form = formBox;
                        const hdrBox = toBox(document.querySelector('header, .logo, .brand, h1, h2'));
                        if (hdrBox) out.header_brand = hdrBox;
                        const bitbBox = toBox(document.querySelector('.bitb-window, .address-bar, .title-bar, .chrome-window'));
                        if (bitbBox) out.bitb_window = bitbBox;
                        const capBox = toBox(document.querySelector('.captcha-modal, .captcha-box, [class*="captcha" i]'));
                        if (capBox) out.captcha_lure = capBox;
                        const dlBox = toBox(document.querySelector('a[href*=".apk" i], a[href*=".exe" i], a[download]'));
                        if (dlBox) out.download_button = dlBox;
                        const cnvBox = toBox(document.querySelector('canvas'));
                        if (cnvBox) out.canvas_hero = cnvBox;
                        for (const ifr of document.querySelectorAll('iframe')) {
                            const st = (ifr.getAttribute('style') || '').toLowerCase().replace(/\\s+/g, '');
                            if (st.includes('opacity:0')) {
                                const b = toBox(ifr);
                                if (b) { out.hidden_iframe = b; break; }
                            }
                        }
                        return out;
                    }"""
                ) or {}
            except Exception:
                capture.dom_bboxes = {}

            # 5. Chụp ảnh giao diện Desktop (1280x720) nén WebP an toàn (tắt animation tránh treo font/ads)
            try:
                desktop_png = page.screenshot(
                    type="png", full_page=False, animations="disabled", timeout=5500
                )
                desktop_dest = settings.previews_dir / f"{scan_id}_desktop.webp"
                if _save_webp_screenshot(desktop_png, desktop_dest):
                    capture.desktop_preview_path = f"/api/previews/{scan_id}/desktop"
            except Exception:
                pass

            # 6. Chuyển Viewport sang Mobile VN (390x844) & chụp ảnh Mobile nén WebP
            try:
                page.set_viewport_size({"width": 390, "height": 844})
                page.wait_for_timeout(200)
                mobile_png = page.screenshot(
                    type="png", full_page=False, animations="disabled", timeout=5000
                )
                mobile_dest = settings.previews_dir / f"{scan_id}_mobile.webp"
                if _save_webp_screenshot(mobile_png, mobile_dest):
                    capture.mobile_preview_path = f"/api/previews/{scan_id}/mobile"
            except Exception:
                pass

            cleanup_old_previews()
    except Exception as exc:
        capture.error = f"Hộp cát không thể hoàn tất tải trang ({type(exc).__name__}: {str(exc)[:180]})."
    finally:
        # Đảm bảo giải phóng 100% tài nguyên trình duyệt & RAM sau mỗi phiên quét
        for obj in (page, context, browser):
            if obj is not None:
                try:
                    obj.close()
                except Exception:
                    pass
        capture.duration_ms = int((time.perf_counter() - started) * 1000)

    return capture


async def execute_sandbox_probe(
    *,
    scan_id: str,
    target_url: str,
    target_registered_domain: str,
    virtual_html: str | None = None,
    probe_wait_ms: int = 1400,
) -> SandboxCapture:
    """Thực thi Hộp cát Playwright bất đồng bộ với Semaphore giới hạn đồng thời."""
    async with _SANDBOX_SEMAPHORE:
        return await asyncio.to_thread(
            _run_sandbox_sync,
            scan_id=scan_id,
            target_url=target_url,
            target_registered_domain=target_registered_domain,
            virtual_html=virtual_html,
            probe_wait_ms=probe_wait_ms,
        )


async def _fetch_cloud_screenshot_bytes(target_url: str) -> bytes | None:
    """
    Chụp ảnh xem trước Website an toàn phía máy chủ cho môi trường Cloud tiết kiệm RAM (Render Free 512MB):
    - Ưu tiên `s0.wp.com/mshots` (~500ms) nếu trả JPEG/PNG thật (bỏ qua GIF đang dựng).
    - Tự động chuyển dự phòng sang `api.microlink.io` hoặc `image.thum.io` để luôn có ảnh sắc nét!
    - Ảnh được tải & nén thành WebP tĩnh trên máy chủ — trình duyệt người dùng KHÔNG bao giờ chạm thẳng web đích!
    """
    from urllib.parse import quote

    import httpx

    encoded = quote(target_url, safe="")
    headers = {"User-Agent": "LaChanSo-SafePreview/1.1"}

    async def _try_provider(client: httpx.AsyncClient, url: str, timeout_s: float) -> bytes | None:
        try:
            async with client.stream("GET", url, timeout=timeout_s) as resp:
                if resp.status_code != 200:
                    return None
                ctype = (resp.headers.get("content-type") or "").lower()
                if not ("image/png" in ctype or "image/jpeg" in ctype or "image/webp" in ctype):
                    return None
                buf = bytearray()
                async for chunk in resp.aiter_bytes():
                    buf.extend(chunk)
                    if len(buf) > 5 * 1024 * 1024:
                        return None
                if len(buf) >= 10_000:
                    return bytes(buf)
        except Exception:
            return None
        return None

    async with httpx.AsyncClient(follow_redirects=True, headers=headers) as client:
        # 1. Thử nhanh mshots trước (thường < 0.6s với các trang phổ biến)
        mshots_url = f"https://s0.wp.com/mshots/v1/{encoded}?w=1280&h=720"
        img = await _try_provider(client, mshots_url, timeout_s=4.5)
        if img:
            return img

        # 2. Chạy song song Microlink & Thum.io, lấy ảnh đầu tiên hợp lệ!
        microlink_url = f"https://api.microlink.io/?url={encoded}&screenshot=true&meta=false&embed=screenshot.url"
        thum_url = f"https://image.thum.io/get/width/1280/crop/720/noanimate/{target_url}"
        tasks = [
            asyncio.create_task(_try_provider(client, microlink_url, timeout_s=8.5)),
            asyncio.create_task(_try_provider(client, thum_url, timeout_s=8.5)),
        ]
        try:
            for coro in asyncio.as_completed(tasks):
                res = await coro
                if res:
                    for t in tasks:
                        if not t.done():
                            t.cancel()
                    return res
        finally:
            for t in tasks:
                if not t.done():
                    t.cancel()
    return None


async def execute_lightweight_cloud_probe(
    *,
    scan_id: str,
    target_url: str,
    target_registered_domain: str,
) -> SandboxCapture:
    """
    Bộ trinh sát HTML/JS + Chụp ảnh Xem trước Siêu nhẹ (< 10 MB RAM) cho Cloud Free (Render 512MB):
    - Kiểm tra chống SSRF trước khi tải HTML tĩnh (tối đa 400 KB) & trích xuất `<title>`, inline `<script>`, HTTP Headers.
    - Song song chụp ảnh xem trước Desktop 1280×720 nén WebP lưu cục bộ để hiển thị an toàn & chạy Vision AI!
    """
    import httpx
    from bs4 import BeautifulSoup

    started = time.perf_counter()
    capture = SandboxCapture(
        final_rendered_url=target_url,
        browser_engine="cloud_safe_preview",
    )

    host = (urlsplit(target_url).hostname or "").lower()
    dns_cache: dict[str, bool] = {}
    if not await asyncio.to_thread(_is_safe_public_host_cached, host, dns_cache):
        capture.ssrf_subrequests_blocked += 1
        capture.error = "Đã chặn truy cập mục tiêu nội bộ (Anti-SSRF)."
        capture.duration_ms = int((time.perf_counter() - started) * 1000)
        return capture

    async def _fetch_html() -> None:
        try:
            async with httpx.AsyncClient(
                follow_redirects=False,
                timeout=6.0,
                headers={"User-Agent": SANDBOX_USER_AGENT, "Accept-Language": "vi-VN,vi;q=0.9,en;q=0.8"},
            ) as client:
                async with client.stream("GET", target_url) as resp:
                    capture.http_status = resp.status_code
                    capture.response_headers = {k.lower(): v[:240] for k, v in resp.headers.items()}
                    ctype = (resp.headers.get("content-type") or "").lower()
                    if "html" in ctype or "xml" in ctype or not ctype:
                        raw_buf = bytearray()
                        async for chunk in resp.aiter_bytes():
                            raw_buf.extend(chunk)
                            if len(raw_buf) >= 400_000:
                                break
                        html = bytes(raw_buf[:400_000]).decode(resp.encoding or "utf-8", errors="ignore")
                        capture.html_dom = html
                        soup = BeautifulSoup(html, "html.parser")
                        if soup.title:
                            capture.page_title = soup.title.get_text(" ", strip=True)[:180]
                        capture.scripts = [
                            {"source": f"inline_script #{idx}", "content": (sc.string or sc.get_text() or "").strip()[:40_000]}
                            for idx, sc in enumerate(soup.find_all("script", src=False), start=1)
                            if (sc.string or sc.get_text() or "").strip()
                        ][:20]
                        capture.executed = True
        except Exception as exc:
            capture.error = f"Không tải được HTML trực tiếp ({type(exc).__name__})."

    async def _fetch_preview() -> None:
        raw_img = await _fetch_cloud_screenshot_bytes(target_url)
        if raw_img:
            dest = settings.previews_dir / f"{scan_id}_desktop.webp"
            if _save_webp_screenshot(raw_img, dest):
                capture.desktop_preview_path = f"/api/previews/{scan_id}/desktop"
                capture.executed = True
                cleanup_old_previews()

    await asyncio.gather(_fetch_html(), _fetch_preview())
    # Cấp 84: Nếu cả 3 nguồn chụp ảnh dự phòng đều không trả ảnh -> tự sinh Thẻ Tóm tắt An toàn WebP bằng PIL thuần
    # giúp >= 95% (thực tế 100%) lượt quét sâu luôn có hình ảnh xem trước trực quan!
    if not capture.desktop_preview_path:
        dest = settings.previews_dir / f"{scan_id}_desktop.webp"
        if generate_safe_summary_card_webp(
            dest_path=dest,
            defanged_url=defang_url(target_url),
            registered_domain=target_registered_domain,
            page_title=capture.page_title or "Website chưa cho phép chụp ảnh trực tiếp",
            http_status=capture.http_status,
        ):
            capture.desktop_preview_path = f"/api/previews/{scan_id}/desktop"
            cleanup_old_previews()
    capture.duration_ms = int((time.perf_counter() - started) * 1000)
    return capture


def generate_safe_summary_card_webp(
    *,
    dest_path: Path,
    defanged_url: str,
    registered_domain: str,
    page_title: str = "",
    http_status: int | None = None,
    size: tuple[int, int] = (960, 540),
    accent_mode: str = "info",
    subtitle: str = "Target blocked remote screenshot capture. Static 5-layer URL, SSL, RDAP, ML & Code checks completed safely.",
    highlights: list[str] | None = None,
) -> bool:
    """Cấp 84 / v2.1: Sinh ảnh Thẻ Xem trước Tóm tắt An toàn (WebP) bằng Pillow thuần khi chạy Cloud Free hoặc đích chặn chụp."""
    try:
        from PIL import Image, ImageDraw

        w, h = size
        img = Image.new("RGB", (w, h), color=(11, 19, 36))
        draw = ImageDraw.Draw(img)
        accent_map = {
            "danger": (239, 68, 68),
            "safe": (16, 185, 129),
            "warning": (245, 158, 11),
            "info": (14, 165, 233),
        }
        accent = accent_map.get(accent_mode, (14, 165, 233))
        draw.rectangle([(0, 0), (w, 14)], fill=accent)
        pad = 24 if w < 500 else 36
        draw.rectangle([(pad, 36), (w - pad, h - 32)], outline=(51, 65, 85), width=2)
        x0 = pad + 20
        max_chars = 42 if w < 500 else 78

        def _ascii(s: str, limit: int = max_chars) -> str:
            return (s or "").encode("ascii", errors="ignore").decode("ascii")[:limit]

        draw.text((x0, 58), _ascii("LA CHAN SO v2.1 — SAFE VISUAL PREVIEW CARD"), fill=accent)
        draw.text((x0, 96), _ascii(f"Domain: {registered_domain}"), fill=(248, 250, 252))
        draw.text((x0, 130), _ascii(f"Defanged: {defanged_url}"), fill=(203, 213, 225))
        draw.text((x0, 164), _ascii(f"Title: {page_title or 'N/A'}"), fill=(148, 163, 184))
        draw.text(
            (x0, 198),
            _ascii(f"HTTP: {http_status if http_status is not None else 'Protected / Isolated Lab'}"),
            fill=(250, 204, 21),
        )
        y = 242
        for line in (highlights or [])[:6]:
            draw.text((x0, y), _ascii(f"- {line}"), fill=(226, 232, 240))
            y += 28
            if y > h - 90:
                break
        draw.text((x0, h - 68), _ascii(subtitle), fill=(110, 231, 183))
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        img.save(str(dest_path), format="WEBP", quality=82)
        return True
    except Exception:
        return False
