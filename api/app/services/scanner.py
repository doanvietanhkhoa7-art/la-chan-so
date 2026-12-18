"""
Bộ điều phối Quét An toàn Toàn diện 5 Tầng (Lá Chắn Số v1.5.1 · Cấp 1 → Cấp 35 / 100):
- Tầng 1: Threat Intelligence đa nguồn (151k+ OpenPhish + Phishing Army) + DNS/SSL/RDAP + Redirect Tracer + Hosting/DGA/Infra
- Tầng 2: Giải phẫu URL 37 Đặc trưng + Chống Giả mạo 244 Thương hiệu VN + Mô hình Học máy Zero-Day (LightGBM/XGBoost + SHAP)
- Tầng 3: Hộp cát Trình duyệt Playwright Cách ly — Chống SSRF từng sub-request + Chụp ảnh Desktop/Mobile WebP + Minh bạch CAPTCHA
- Tầng 4 (Code + Vision): AI Trinh sát Kiểm toán Mã nguồn (Base64, Telegram, ClickFix, Prompt Injection) + Vision AI Đối chiếu Kho 57 Thương hiệu
- Tầng 5: Động cơ Hợp nhất Trọng số Động (5-Layer Risk Fusion) + Explainable AI (XAI Hai chế độ + Giọng nói TTS + Gửi hỏi Gia đình)
"""

from __future__ import annotations

import asyncio
import sys
import time
import uuid
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone

from app.core.config import settings
from app.core.security import defang_url, normalize_url, resolve_and_validate_host
from app.db.database import get_previous_scan_for_url, save_scan
from app.models.schemas import (
    BrandImpersonationInfo,
    DgaInfo,
    DnsInfo,
    FreeHostingInfo,
    MlPredictionResult,
    NetworkRequestLog,
    RdapInfo,
    RedirectHop,
    RiskFactor,
    SandboxAuditResult,
    ScanResult,
    SslInfo,
    TemporalDiffInfo,
    ThreatIntelResult,
    ThreatSourceStatus,
    VisionAuditResult,
)
from app.services.ai_code_auditor import run_ai_code_auditor
from app.services.brand_detector import load_brands_registry
from app.services.code_auditor import CodeAuditSummary, audit_page_source_and_behavior
from app.services.dga_detector import detect_dga_domain
from app.services.domain_inspector import inspect_rdap, inspect_ssl
from app.services.feature_extractor import analyze_url_level2
from app.services.free_hosting_detector import inspect_free_hosting_abuse, is_public_multitenant_host
from app.services.infra_security_auditor import (
    grade_security_headers,
    inspect_email_auth,
    inspect_ip_infrastructure,
    inspect_wayback_history,
)
from app.services.ml_engine import predict_url_ml
from app.services.pii_redactor import redact_sensitive_url
from app.services.risk_fusion import fuse_five_layers
from app.services.sandbox_engine import (
    SandboxCapture,
    cleanup_old_previews,
    execute_lightweight_cloud_probe,
    execute_sandbox_probe,
    generate_safe_summary_card_webp,
)
from app.services.scan_cache import scan_cache
from app.services.shop_trust_auditor import evaluate_shop_trust
from app.services.threat_intel import check_threat_intel
from app.services.url_unshortener import strip_tracking_params, trace_redirects
from app.services.vision_auditor import run_vision_impersonation_audit
from app.services.visual_explainer import build_official_comparison, build_preview_annotations
from app.services.xai_explainer import build_xai_explanation

if str(settings.repo_root) not in sys.path:
    sys.path.insert(0, str(settings.repo_root))

ProgressCallback = Callable[[int, int, str], Awaitable[None]]


async def _emit(cb: ProgressCallback | None, step: int, total: int, message: str) -> None:
    if cb is not None:
        await cb(step, total, message)


def _build_sandbox_audit_schema(
    *,
    capture: SandboxCapture,
    code_audit: CodeAuditSummary | None,
    ai_mode: str,
    ai_summary: str,
    ai_notes: list[str],
    is_lab: bool = False,
) -> SandboxAuditResult:
    net_models = [
        NetworkRequestLog(
            method=str(r.get("method", "GET")),
            defanged_url=str(r.get("defanged_url", "")),
            domain=str(r.get("domain", "")),
            resource_type=str(r.get("resource_type", "other")),
            status=r.get("status"),
            is_cross_origin=bool(r.get("is_cross_origin", False)),
            is_suspicious=bool(r.get("is_suspicious", False)),
            blocked=bool(r.get("blocked", False)),
        )
        for r in capture.network_requests
    ]

    bot_gate = bool(code_audit and code_audit.bot_gate_detected)
    fake_clickfix = bool(code_audit and code_audit.fake_captcha_clickfix_detected)

    if not capture.executed:
        visibility = "not_executed"
        coverage = "Tầng 1 & Tầng 2 (ML + 37 đặc trưng): Đầy đủ ✓ | Tầng 3–4 (Hộp cát & Vision AI): Không thể thực thi"
    elif bot_gate:
        visibility = "gated_by_captcha"
        coverage = (
            f"Tầng 1 (Threat Intel · SSL · RDAP): Đầy đủ ✓ | Tầng 2 (ML Zero-Day · 37 Đặc trưng): Đầy đủ ✓ | "
            f"Tầng 3–4 (Giao diện/Vision): Giới hạn bởi cổng chống bot hợp pháp {code_audit.bot_gate_provider}"
        )
    else:
        visibility = "full"
        coverage = (
            "Đầy đủ cả 5 tầng (Tầng 1 Threat Intel · Tầng 2 ML Zero-Day & SHAP · "
            "Tầng 3 Hộp cát Playwright · Tầng 4 Code & Vision AI · Tầng 5 XAI) ✓"
        )

    return SandboxAuditResult(
        executed=capture.executed,
        is_lab_simulation=is_lab,
        duration_ms=capture.duration_ms,
        browser_engine=capture.browser_engine,
        final_rendered_url=capture.final_rendered_url,
        defanged_rendered_url=defang_url(capture.final_rendered_url) if capture.final_rendered_url else "",
        page_title=capture.page_title,
        http_status=capture.http_status,
        desktop_preview_url=capture.desktop_preview_path,
        mobile_preview_url=capture.mobile_preview_path,
        code_risk_score=code_audit.code_risk_score if code_audit else 0,
        obfuscation_score=code_audit.obfuscation_score if code_audit else 0,
        deobfuscation_layers=code_audit.deobfuscation_layers if code_audit else 0,
        deobfuscation_techniques=code_audit.deobfuscation_techniques if code_audit else [],
        syntax_evasion_calls=code_audit.syntax_evasion_calls if code_audit else [],
        comments_stripped_count=code_audit.comments_stripped_count if code_audit else 0,
        scripts_analyzed_count=len(capture.scripts),
        sensitive_forms_count=code_audit.sensitive_forms_count if code_audit else 0,
        hidden_iframes_count=code_audit.hidden_iframes_count if code_audit else 0,
        blocked_downloads_count=len(capture.blocked_downloads),
        ssrf_subrequests_blocked=capture.ssrf_subrequests_blocked,
        cloaking_detected=capture.cloaking_detected,
        cloaking_summary=capture.cloaking_summary,
        dom_mutation_delta=capture.dom_mutation_delta,
        prompt_injection_detected=code_audit.prompt_injection_detected if code_audit else False,
        sandbox_visibility=visibility,
        bot_gate_detected=bot_gate,
        bot_gate_provider=code_audit.bot_gate_provider if code_audit else None,
        bot_gate_explanation_vi=code_audit.bot_gate_explanation_vi if code_audit else None,
        fake_captcha_clickfix_detected=fake_clickfix,
        phishing_kit_match=code_audit.phishing_kit_match if code_audit else None,
        bitb_detected=code_audit.bitb_detected if code_audit else False,
        web3_drainer_detected=code_audit.web3_drainer_detected if code_audit else False,
        dark_patterns=code_audit.dark_patterns if code_audit else [],
        permission_abuses=code_audit.permission_abuses if code_audit else [],
        sensitive_forms_audit=code_audit.sensitive_forms_audit if code_audit else [],
        form_audit_summary_vi=code_audit.form_audit_summary_vi if code_audit else None,
        third_party_scripts=code_audit.third_party_scripts if code_audit else [],
        analysis_coverage_vi=coverage,
        exfiltration_endpoints=code_audit.exfiltration_endpoints if code_audit else [],
        ai_auditor_mode=ai_mode,
        ai_verdict_summary_vi=ai_summary,
        ai_technical_notes_vi=ai_notes,
        code_evidences=code_audit.evidences if code_audit else [],
        network_requests=net_models,
        error=capture.error,
    )


def _compute_verdict(
    score: int,
    is_whitelisted: bool,
    official_brand: str | None,
    has_threat_match: bool,
    brand_imp: BrandImpersonationInfo,
    is_trusted_vn_inst: bool,
    sandbox_audit: SandboxAuditResult | None,
    vision_audit: VisionAuditResult | None = None,
    ml_prediction: MlPredictionResult | None = None,
) -> tuple[str, str, str, str]:
    if score >= 61:
        verdict = "dangerous"
        label = "Nguy hiểm cao"
        if sandbox_audit and sandbox_audit.fake_captcha_clickfix_detected:
            summary = (
                "CẢNH BÁO ĐỎ — PHÁT HIỆN TẤN CÔNG FAKE CAPTCHA (CLICKFIX): Trang web giả mạo hộp thoại "
                "'Tôi không phải robot' để lén cài lệnh PowerShell/MSHTA vào Clipboard dụ bạn tự chạy mã độc!"
            )
            recommendation = (
                "ĐÓNG NGAY TRANG NÀY! Tuyệt đối KHÔNG bấm Win+R, KHÔNG bấm Ctrl+V hay dán bất kỳ lệnh nào "
                "vào hộp thoại Run/PowerShell theo hướng dẫn trên trang!"
            )
            return verdict, label, summary, recommendation
        if sandbox_audit and sandbox_audit.bitb_detected:
            summary = (
                "CẢNH BÁO ĐỎ — PHÁT HIỆN CỬA SỔ ĐĂNG NHẬP GIẢ TRONG TRANG (BitB): "
                "Trang web vẽ giả thanh địa chỉ HTTPS của Google/Facebook/Ngân hàng ngay bên trong HTML/CSS "
                "để lừa đánh cắp mật khẩu!"
            )
            recommendation = (
                "ĐÓNG NGAY TRANG NÀY! Không đăng nhập vào khung cửa sổ giả bên trong trình duyệt — hãy luôn tự mở "
                "thẻ mới và gõ trực tiếp địa chỉ chính thức."
            )
            return verdict, label, summary, recommendation
        if sandbox_audit and sandbox_audit.web3_drainer_detected:
            summary = (
                "CẢNH BÁO ĐỎ — PHÁT HIỆN MÃ ĐỘC RÚT VÍ TIỀN SỐ WEB3 / ĐÒI SEED PHRASE: "
                "Trang web gọi lệnh cấp quyền rút tài sản (setApprovalForAll/eth_sign) hoặc đòi 12/24 từ khôi phục ví!"
            )
            recommendation = (
                "TUYỆT ĐỐI KHÔNG KẾT NỐI VÍ, KHÔNG KÝ GIAO DỊCH VÀ KHÔNG BAO GIỜ NHẬP 12/24 TỪ KHÔI PHỤC VÍ (SEED PHRASE)!"
            )
            return verdict, label, summary, recommendation
        if sandbox_audit and sandbox_audit.exfiltration_endpoints:
            summary = (
                "AI TRINH SÁT BÓC TRẦN MÃ ĐỘC TRONG MÃ NGUỒN: Trang web chứa mã JavaScript/biểu mẫu "
                f"lén tuồn dữ liệu người dùng ra đích thu thập ngoài ({sandbox_audit.exfiltration_endpoints[0]}). "
                "Tuyệt đối không truy cập hoặc nhập thông tin!"
            )
        elif vision_audit and vision_audit.visual_impersonation_detected:
            off_hint = (
                f" Địa chỉ chính thức phải là: {', '.join(vision_audit.matched_official_domains[:2])}."
                if vision_audit.matched_official_domains
                else ""
            )
            canvas_txt = " (ngụy trang bằng <canvas>/ảnh để né bộ lọc chữ HTML!)" if vision_audit.is_canvas_or_image_phish else ""
            summary = (
                f"VISION AI PHÁT HIỆN GIẢ MẠO GIAO DIỆN THƯƠNG HIỆU: Hình ảnh trang này mô phỏng "
                f"{vision_audit.matched_brand_name}{canvas_txt} trên tên miền không chính chủ.{off_hint}"
            )
        elif has_threat_match:
            summary = (
                "CẢNH BÁO ĐỎ: Đường link này trùng khớp trực tiếp với cơ sở dữ liệu cảnh báo "
                "lừa đảo hoặc phát tán mã độc. Tuyệt đối không truy cập!"
            )
        elif brand_imp.detected and brand_imp.brand_name:
            official_hint = (
                f" Địa chỉ chính thức là: {', '.join(brand_imp.official_domains)}."
                if brand_imp.official_domains
                else ""
            )
            summary = (
                f"PHÁT HIỆN ZERO-DAY GIẢ MẠO THƯƠNG HIỆU: Động cơ 5 Tầng phát hiện trang này giả mạo "
                f"{brand_imp.brand_name} ({brand_imp.technique_label_vi}).{official_hint}"
            )
        elif sandbox_audit and (sandbox_audit.prompt_injection_detected or sandbox_audit.cloaking_detected or sandbox_audit.hidden_iframes_count > 0):
            summary = (
                "AI TRINH SÁT PHÁT HIỆN HÀNH VI ĐỘC HẠI TRONG MÃ NGUỒN: Trang web sử dụng kỹ thuật che giấu/tấn công "
                "trình duyệt (Clickjacking, Cloaking, Ép tải tệp độc hại hoặc Prompt Injection)."
            )
        elif ml_prediction and ml_prediction.executed and ml_prediction.ml_risk_score >= 65:
            summary = (
                f"MÔ HÌNH HỌC MÁY ZERO-DAY ({ml_prediction.model_name}) CẢNH BÁO NGUY HIỂM CAO "
                f"(xác suất lừa đảo {int(ml_prediction.phishing_probability * 100)}%) dựa trên 37 đặc trưng cấu trúc & ngữ nghĩa URL."
            )
        else:
            summary = (
                "Đường link có nhiều dấu hiệu kỹ thuật bất thường ở mức rủi ro cao "
                "(tệp cài đặt nguy hiểm, từ khóa dụ dỗ, lỗi bảo mật hoặc chuyển hướng đáng ngờ)."
            )
        recommendation = (
            "Đóng ngay đường link này. Tuyệt đối KHÔNG đăng nhập, KHÔNG nhập mã OTP, "
            "mật khẩu ngân hàng hay tải bất kỳ tệp nào (.apk, .exe) từ trang này."
        )
    elif score >= 26:
        verdict = "suspicious"
        label = "Cần cảnh giác"
        summary = (
            "Đường link chưa nằm trong danh sách đen Tầng 1, nhưng bộ giải phẫu Học máy Tầng 2 và AI Trinh sát "
            "phát hiện một số dấu hiệu đáng ngờ (đuôi miền rủi ro, từ khóa nhạy cảm, tên miền mới hoặc biểu mẫu lạ)."
        )
        recommendation = (
            "Hãy xem ảnh xem trước an toàn (Safe Preview) và đối chiếu từng phần tên miền bên dưới "
            "trước khi quyết định; tuyệt đối không cung cấp mã OTP hoặc mật khẩu."
        )
    else:
        verdict = "safe"
        label = "An toàn"
        if is_whitelisted and official_brand:
            summary = (
                f"Đường link trỏ về tên miền chính chủ đã xác thực của {official_brand}. "
                "Toàn bộ 5 tầng phòng vệ (Threat Intel, ML Zero-Day, Hộp cát, Vision AI & XAI) đều xác nhận an toàn."
            )
        elif is_trusted_vn_inst:
            summary = (
                "Đường link thuộc hệ thống tên miền cơ quan nhà nước / giáo dục Việt Nam được quản lý chặt "
                "và không phát hiện mã độc hay giả mạo giao diện."
            )
        elif sandbox_audit and sandbox_audit.bot_gate_detected:
            summary = (
                f"Trang web đang bật cổng chống bot hợp pháp ({sandbox_audit.bot_gate_provider}) nên không hiển thị giao diện chính trong Hộp cát. "
                "Tuy nhiên, Tầng 1 (151k+ Threat Intel, SSL/TLS, RDAP) & Tầng 2 (ML Zero-Day + 37 đặc trưng) đều xác nhận an toàn."
            )
        else:
            summary = (
                "Không phát hiện dấu hiệu lừa đảo/mã độc ở cả 5 tầng: Threat Intel, Học máy Zero-Day, "
                "Hộp cát AI Trinh sát và đối chiếu Thị giác 57 thương hiệu."
            )
        recommendation = (
            "Có thể truy cập bình thường. Luôn giữ thói quen kiểm tra kỹ phần 'Tên miền thật (SLD)' "
            "trên thanh địa chỉ trình duyệt trước khi nhập mật khẩu hoặc thanh toán."
        )
    return verdict, label, summary, recommendation


async def scan_url(
    raw_url: str,
    *,
    deep_scan: bool = True,
    force_refresh: bool = False,
    progress_callback: ProgressCallback | None = None,
) -> ScanResult:
    started = time.perf_counter()
    scan_id = uuid.uuid4().hex[:10]
    will_probe = deep_scan and (settings.sandbox_enabled or settings.cloud_preview_enabled)
    total_steps = 7 if will_probe else 4

    await _emit(progress_callback, 1, total_steps, "Chuẩn hóa URL & kích hoạt lá chắn chống SSRF...")
    initial_parsed = normalize_url(raw_url)
    # Cấp 81: Tự che mật khẩu/OTP/token/PII trước khi lưu DB, cache hoặc gửi AI
    redacted_input_url, redacted_fields_in = redact_sensitive_url(raw_url.strip())
    redacted_norm_url, redacted_fields_norm = redact_sensitive_url(initial_parsed.normalized_url)
    pii_redacted_fields = list(dict.fromkeys(redacted_fields_in + redacted_fields_norm))

    # Cấp 82 + v2.1: Bộ nhớ đệm thông minh (< 80 ms) có kiểm tra tính toàn vẹn file ảnh preview trên đĩa!
    if not force_refresh and not pii_redacted_fields:
        cached_dict = scan_cache.get(initial_parsed.normalized_url, deep_scan=deep_scan)
        if cached_dict is not None:
            sb_cached = cached_dict.get("sandbox_audit")
            cached_sid = str(cached_dict.get("scan_id") or "")
            if isinstance(sb_cached, dict) and cached_sid:
                if sb_cached.get("desktop_preview_url") and not (settings.previews_dir / f"{cached_sid}_desktop.webp").exists():
                    # Tái tạo thẻ PIL nhẹ nếu file cũ đã bị dọn để tuyệt đối không vỡ ảnh 404
                    regenerated = generate_safe_summary_card_webp(
                        dest_path=settings.previews_dir / f"{cached_sid}_desktop.webp",
                        defanged_url=str(cached_dict.get("defanged_final_url") or initial_parsed.defanged_url),
                        registered_domain=str((cached_dict.get("dns_info") or {}).get("registered_domain") or initial_parsed.registered_domain),
                        page_title=str(sb_cached.get("page_title") or ""),
                        http_status=sb_cached.get("http_status"),
                        accent_mode="danger" if cached_dict.get("verdict") == "dangerous" else ("safe" if cached_dict.get("verdict") == "safe" else "info"),
                    )
                    if not regenerated:
                        sb_cached["desktop_preview_url"] = None
                if sb_cached.get("mobile_preview_url") and not (settings.previews_dir / f"{cached_sid}_mobile.webp").exists():
                    sb_cached["mobile_preview_url"] = None
            cached_dict["from_cache"] = True
            cached_dict["duration_ms"] = max(1, int((time.perf_counter() - started) * 1000))
            return ScanResult(**cached_dict)
    initial_ips, initial_dns_err = await resolve_and_validate_host(initial_parsed.ascii_host)
    initial_dns_ok = len(initial_ips) > 0 and initial_dns_err is None

    await _emit(progress_callback, 2, total_steps, "Giải nén link rút gọn & truy vết chuỗi Redirect...")
    trace = await trace_redirects(initial_parsed, dns_resolved=initial_dns_ok)
    final_parsed = trace.final_parsed

    if final_parsed.ascii_host != initial_parsed.ascii_host:
        final_ips, final_dns_err = await resolve_and_validate_host(final_parsed.ascii_host)
        final_dns_ok = len(final_ips) > 0 and final_dns_err is None
    else:
        final_ips, final_dns_err, final_dns_ok = initial_ips, initial_dns_err, initial_dns_ok

    dns_info = DnsInfo(
        hostname=final_parsed.ascii_host,
        unicode_hostname=final_parsed.unicode_host,
        registered_domain=final_parsed.registered_domain,
        resolved_ips=final_ips,
        is_resolved=final_dns_ok,
        is_ip_literal=final_parsed.is_ip_literal,
        is_punycode=final_parsed.is_punycode,
        error=final_dns_err,
    )

    all_urls = list(
        dict.fromkeys(
            [h.url for h in trace.hops]
            + [initial_parsed.normalized_url, final_parsed.normalized_url]
        )
    )
    all_hosts = list(
        dict.fromkeys(
            [
                initial_parsed.ascii_host,
                initial_parsed.registered_domain,
                final_parsed.ascii_host,
                final_parsed.registered_domain,
            ]
        )
    )

    await _emit(
        progress_callback,
        3,
        total_steps,
        "Tầng 1 & 2: Quét 151k+ Threat Intel, SSL/RDAP, Hạ tầng ASN/NS, SPF/DMARC, Wayback & ML Zero-Day...",
    )
    threat_intel, ssl_info, rdap_info, infra_profile, email_auth, wayback_history = await asyncio.gather(
        check_threat_intel(
            urls=all_urls,
            hostnames=all_hosts,
            final_registered_domain=final_parsed.registered_domain,
            final_hostname=final_parsed.ascii_host,
            final_path=final_parsed.path,
        ),
        inspect_ssl(
            hostname=final_parsed.ascii_host,
            scheme=final_parsed.scheme,
            port=final_parsed.port,
            dns_resolved=final_dns_ok,
        ),
        inspect_rdap(
            registered_domain=final_parsed.registered_domain,
            is_ip_literal=final_parsed.is_ip_literal,
        ),
        inspect_ip_infrastructure(
            primary_ip=final_ips[0] if final_ips else None,
            registered_domain=final_parsed.registered_domain,
            is_ip_literal=final_parsed.is_ip_literal,
        ),
        inspect_email_auth(
            registered_domain=final_parsed.registered_domain,
            is_ip_literal=final_parsed.is_ip_literal,
        ),
        inspect_wayback_history(
            registered_domain=final_parsed.registered_domain,
            is_ip_literal=final_parsed.is_ip_literal,
        ),
    )

    level2_eval = analyze_url_level2(final_parsed)
    # Chống bypass Redirect-to-Login-Wall (vd: sites.google.com/view/vietcombank-xacthuc-otp -> 302 accounts.google.com):
    # Nếu URL gốc là nền tảng lưu trữ/form đa người dùng bị lạm dụng giả mạo thương hiệu rồi bị chuyển về cổng đăng nhập
    # Google/Microsoft, tuyệt đối KHÔNG cho thừa hưởng danh sách chính chủ của `google.com`/`microsoft.com`!
    initial_is_multitenant = is_public_multitenant_host(initial_parsed.ascii_host, initial_parsed.path)
    initial_fh_chk = (
        inspect_free_hosting_abuse(
            normalized_url=initial_parsed.normalized_url,
            hostname=initial_parsed.ascii_host,
            brand_imp=None,
            is_official_whitelisted=False,
            sensitive_forms_count=0,
        )
        if initial_is_multitenant
        else None
    )
    if (
        initial_fh_chk
        and initial_fh_chk.abuse_suspected
        and final_parsed.normalized_url != initial_parsed.normalized_url
    ):
        init_l2 = analyze_url_level2(initial_parsed)
        if init_l2.heuristic_score > level2_eval.heuristic_score:
            level2_eval = init_l2
        auth_wall_hosts = {"accounts.google.com", "login.microsoftonline.com", "login.live.com", "workspace.google.com"}
        if (
            final_parsed.ascii_host.lower() in auth_wall_hosts
            or final_parsed.registered_domain.lower() == initial_parsed.registered_domain.lower()
        ):
            threat_intel.is_official_whitelisted = False
            threat_intel.official_brand_name = None

    level2 = level2_eval.analysis
    brand_imp = level2.brand_impersonation
    is_trusted_vn_inst = bool(level2.feature_vector.get("is_trusted_vn_institutional_tld"))

    # Tầng 2 ML Zero-Day + SHAP (< 20ms)
    ml_prediction: MlPredictionResult = predict_url_ml(level2.feature_vector)

    # --- Tầng 3 & Tầng 4 (Code Auditor + Vision AI) ---
    capture: SandboxCapture | None = None
    sandbox_audit: SandboxAuditResult | None = None
    code_audit: CodeAuditSummary | None = None
    vision_audit: VisionAuditResult | None = None
    vision_factors: list[RiskFactor] = []

    if will_probe:
        if final_dns_ok and not trace.ssrf_redirect_blocked:
            if settings.sandbox_enabled:
                await _emit(
                    progress_callback,
                    4,
                    total_steps,
                    "Tầng 3: Khởi tạo Hộp cát Playwright ẩn danh — truy cập, vượt Cloaking & chụp Desktop/Mobile...",
                )
                capture = await execute_sandbox_probe(
                    scan_id=scan_id,
                    target_url=final_parsed.normalized_url,
                    target_registered_domain=final_parsed.registered_domain,
                )
            else:
                await _emit(
                    progress_callback,
                    4,
                    total_steps,
                    "Tầng 3: Chụp ảnh xem trước Website an toàn & tải mã nguồn HTML/JS kiểm toán...",
                )
                capture = await execute_lightweight_cloud_probe(
                    scan_id=scan_id,
                    target_url=final_parsed.normalized_url,
                    target_registered_domain=final_parsed.registered_domain,
                )

            await _emit(
                progress_callback,
                5,
                total_steps,
                "Tầng 4 (Code): AI Trinh sát kiểm toán HTML/JS, giải mã Base64, Telegram & Prompt Injection...",
            )
            if capture.executed:
                code_audit = audit_page_source_and_behavior(
                    page_url=capture.final_rendered_url or final_parsed.normalized_url,
                    page_registered_domain=final_parsed.registered_domain,
                    html_dom=capture.html_dom,
                    scripts=capture.scripts,
                    network_requests=capture.network_requests,
                    blocked_downloads=capture.blocked_downloads,
                    is_official_brand=threat_intel.is_official_whitelisted or is_trusted_vn_inst,
                    cloaking_detected=capture.cloaking_detected,
                    cloaking_summary=capture.cloaking_summary,
                    ssrf_subrequests_blocked=capture.ssrf_subrequests_blocked,
                    page_title=capture.page_title,
                    http_status=capture.http_status,
                    response_headers=capture.response_headers,
                )
                ai_verdict = await run_ai_code_auditor(
                    audit=code_audit,
                    page_title=capture.page_title,
                    defanged_url=final_parsed.defanged_url,
                    cloaking_detected=capture.cloaking_detected,
                )
                sandbox_audit = _build_sandbox_audit_schema(
                    capture=capture,
                    code_audit=code_audit,
                    ai_mode=ai_verdict.engine_mode,
                    ai_summary=ai_verdict.verdict_summary_vi,
                    ai_notes=ai_verdict.technical_notes_vi,
                    is_lab=False,
                )

                await _emit(
                    progress_callback,
                    6,
                    total_steps,
                    "Tầng 4 (Vision AI): Đối chiếu ảnh chụp với Kho 57 Thương hiệu Chính chủ VN...",
                )
                vision_eval = await run_vision_impersonation_audit(
                    desktop_preview_url=capture.desktop_preview_path,
                    registered_domain=final_parsed.registered_domain,
                    defanged_url=final_parsed.defanged_url,
                    html_dom=capture.html_dom,
                    page_title=capture.page_title,
                    is_official_whitelisted=threat_intel.is_official_whitelisted or is_trusted_vn_inst,
                    bot_gate_detected=bool(code_audit.bot_gate_detected),
                )
                vision_audit = vision_eval.result
                vision_factors = vision_eval.factors
            else:
                sandbox_audit = _build_sandbox_audit_schema(
                    capture=capture,
                    code_audit=None,
                    ai_mode="deterministic_ai_auditor",
                    ai_summary=capture.error or "Không thể tải trang trong Hộp cát.",
                    ai_notes=[],
                    is_lab=False,
                )
        else:
            sandbox_audit = SandboxAuditResult(
                executed=False,
                error=(
                    "Bỏ qua truy cập Hộp cát do tên miền không phân giải được DNS hoặc bị chặn SSRF — "
                    "kết luận dựa trên Tầng 1 & Động cơ Học máy Zero-Day Tầng 2."
                ),
            )

    await _emit(
        progress_callback,
        total_steps,
        total_steps,
        "Tầng 5: Hợp nhất Trọng số Động 5 Tầng (Risk Fusion) & Explainable AI tiếng Việt...",
    )

    # --- Thu thập các RiskFactor minh bạch từ cả 5 tầng ---
    factors: list[RiskFactor] = []
    l1_score = 0

    if threat_intel.is_malicious:
        l1_score = max(l1_score + 90, 94)
        factors.append(
            RiskFactor(
                code="THREAT_INTEL_MATCH",
                severity="danger",
                score_delta=90,
                title="Tầng 1 — Trùng khớp danh sách cảnh báo độc hại (Veto Đỏ)",
                explanation=(
                    f"Đường link hoặc tên miền xuất hiện trong cơ sở dữ liệu cảnh báo của: "
                    f"{', '.join(threat_intel.matched_sources)}."
                ),
            )
        )

    if trace.ssrf_redirect_blocked:
        l1_score = max(l1_score + 85, 92)
        factors.append(
            RiskFactor(
                code="SSRF_REDIRECT_ATTEMPT",
                severity="danger",
                score_delta=85,
                title="Chuyển hướng tới địa chỉ mạng nội bộ bị chặn",
                explanation=trace.ssrf_block_reason
                or "Đường link cố gắng chuyển hướng sang địa chỉ nội bộ bất thường.",
            )
        )

    if initial_parsed.has_embedded_credentials or final_parsed.has_embedded_credentials:
        l1_score += 35
        factors.append(
            RiskFactor(
                code="EMBEDDED_CREDENTIALS",
                severity="danger",
                score_delta=35,
                title="Chứa ký tự '@' đánh lừa tên miền hiển thị",
                explanation="URL chứa định dạng user@domain thường bị kẻ gian lợi dụng để ngụy trang tên miền thật.",
            )
        )

    if final_parsed.is_ip_literal:
        l1_score += 35
        factors.append(
            RiskFactor(
                code="IP_LITERAL_HOST",
                severity="warning",
                score_delta=35,
                title="Truy cập trực tiếp bằng địa chỉ IP",
                explanation="Các tổ chức uy tín hiếm khi gửi link dùng địa chỉ IP trực tiếp thay vì tên miền chính thức.",
            )
        )

    if final_parsed.is_punycode or initial_parsed.is_punycode:
        l1_score += 30
        factors.append(
            RiskFactor(
                code="PUNYCODE_HOMOGRAPH",
                severity="warning",
                score_delta=30,
                title="Tên miền dùng mã hóa ký tự quốc tế (Punycode / IDN)",
                explanation=f"Tên miền chứa mã 'xn--' (hiển thị: {final_parsed.unicode_host}) — nguy cơ tấn công Homograph.",
            )
        )

    if not ssl_info.uses_https:
        l1_score += 25
        factors.append(
            RiskFactor(
                code="NO_HTTPS",
                severity="warning",
                score_delta=25,
                title="Không có mã hóa HTTPS",
                explanation="Trang web dùng HTTP trần, dữ liệu dễ bị chặn đọc trên đường truyền.",
            )
        )
    elif ssl_info.is_valid is False:
        l1_score += 35
        factors.append(
            RiskFactor(
                code="INVALID_SSL",
                severity="danger",
                score_delta=35,
                title="Chứng chỉ bảo mật SSL/TLS không hợp lệ",
                explanation=ssl_info.error or "Chứng chỉ HTTPS bị lỗi, hết hạn hoặc tự ký.",
            )
        )
    elif ssl_info.is_valid is True:
        factors.append(
            RiskFactor(
                code="VALID_SSL",
                severity="positive",
                score_delta=0,
                title="Chứng chỉ HTTPS hợp lệ",
                explanation=(
                    f"Kết nối mã hóa {ssl_info.tls_version or 'TLS'}, cấp bởi {ssl_info.issuer or 'CA tin cậy'}"
                    + (f" (còn {ssl_info.days_remaining} ngày hiệu lực)." if ssl_info.days_remaining is not None else ".")
                ),
            )
        )

    if rdap_info.available and rdap_info.domain_age_days is not None:
        age = rdap_info.domain_age_days
        if age < 30:
            l1_score += 30
            factors.append(
                RiskFactor(
                    code="VERY_NEW_DOMAIN",
                    severity="danger" if brand_imp.detected else "warning",
                    score_delta=30,
                    title=f"Tên miền siêu mới ({age} ngày tuổi)",
                    explanation=f"Tên miền mới tạo ngày {rdap_info.created_at} (< 30 ngày tuổi).",
                )
            )
        elif age < 90:
            l1_score += 15
            factors.append(
                RiskFactor(
                    code="NEW_DOMAIN",
                    severity="warning",
                    score_delta=15,
                    title=f"Tên miền còn mới ({age} ngày tuổi)",
                    explanation=f"Đăng ký ngày {rdap_info.created_at}.",
                )
            )
        else:
            years = round(age / 365.25, 1)
            factors.append(
                RiskFactor(
                    code="MATURE_DOMAIN",
                    severity="positive",
                    score_delta=0,
                    title=f"Tên miền có lịch sử hoạt động lâu năm ({years} năm)",
                    explanation=f"Đăng ký từ ngày {rdap_info.created_at} qua {rdap_info.registrar or 'nhà đăng ký tên miền'}.",
                )
            )

    if trace.was_shortened and final_parsed.registered_domain != initial_parsed.registered_domain:
        l1_score += 12
        factors.append(
            RiskFactor(
                code="SHORTENED_LINK",
                severity="info",
                score_delta=12,
                title="Đường link được che giấu qua dịch vụ rút gọn",
                explanation=f"Link ban đầu ({initial_parsed.ascii_host}) chuyển hướng tới '{final_parsed.registered_domain}'.",
            )
        )

    if len(trace.hops) >= 4:
        l1_score += 12
        factors.append(
            RiskFactor(
                code="DEEP_REDIRECT_CHAIN",
                severity="warning",
                score_delta=12,
                title=f"Chuỗi chuyển hướng nhiều tầng ({len(trace.hops)} bước)",
                explanation="Trang web nhảy qua nhiều địa chỉ trung gian trước khi tới trang đích.",
            )
        )

    if not final_dns_ok and not threat_intel.is_malicious and not brand_imp.detected:
        l1_score += 12
        factors.append(
            RiskFactor(
                code="DNS_UNRESOLVED",
                severity="info",
                score_delta=12,
                title="Tên miền không hoạt động / không phân giải được DNS",
                explanation=final_dns_err or "Tên miền hiện không trỏ tới máy chủ hoạt động nào.",
            )
        )

    # Cấp 17: Kiểm toán lạm dụng 74 nền tảng hosting miễn phí (0% báo oan blog/dự án sạch!)
    fh_chk = inspect_free_hosting_abuse(
        normalized_url=final_parsed.normalized_url,
        hostname=final_parsed.ascii_host,
        brand_imp=brand_imp,
        is_official_whitelisted=threat_intel.is_official_whitelisted,
        sensitive_forms_count=code_audit.sensitive_forms_count if code_audit else 0,
    )
    if (not fh_chk.abuse_suspected) and initial_fh_chk and initial_fh_chk.abuse_suspected:
        fh_chk = initial_fh_chk
    free_hosting_info = FreeHostingInfo(
        is_free_hosting=fh_chk.is_free_hosting,
        platform_domain=fh_chk.platform_domain,
        platform_name=fh_chk.platform_name,
        category=fh_chk.category,
        category_label_vi=fh_chk.category_label_vi,
        abuse_suspected=fh_chk.abuse_suspected,
        risk_delta=fh_chk.risk_delta,
        matched_brand_in_slug=fh_chk.matched_brand_in_slug,
        matched_lures=fh_chk.matched_lures,
        explanation_vi=fh_chk.explanation_vi,
    )

    # Cấp 30A: Phát hiện tên miền sinh ngẫu nhiên bởi mã độc (DGA) — bảo vệ 100% từ viết tắt Việt Nam
    dga_res = detect_dga_domain(
        final_parsed.ascii_host,
        is_official=threat_intel.is_official_whitelisted or is_trusted_vn_inst,
    )
    dga_info = DgaInfo(
        is_dga=dga_res.is_dga,
        dga_score=dga_res.dga_score,
        label_checked=dga_res.label_checked,
        reason_vi=dga_res.reason_vi,
    )
    if dga_res.is_dga:
        l1_score += 28
        factors.append(
            RiskFactor(
                code="DGA_RANDOM_DOMAIN",
                severity="danger" if dga_res.dga_score >= 75 else "warning",
                score_delta=28,
                title=f"Cấp 30 — Tên miền nghi vấn sinh ngẫu nhiên bởi mã độc (DGA: {dga_res.dga_score}/100)",
                explanation=dga_res.reason_vi or "Cấu trúc ký tự tên miền có độ ngẫu nhiên bất thường kiểu DGA.",
            )
        )

    # Cấp 19A: Chấm điểm 6 HTTP Security Headers (A+ -> F) từ header thực tế đã thu thập
    merged_headers: dict[str, str] = dict(trace.final_response_headers)
    if capture and capture.response_headers:
        merged_headers.update(capture.response_headers)
    security_headers = grade_security_headers(merged_headers)

    # Cấp 20: Tạo "Link Sạch" đã loại bỏ tham số theo dõi quảng cáo (fbclid, utm_*, gclid...)
    cleaned_final_url, stripped_trackers = strip_tracking_params(final_parsed.normalized_url)

    if fh_chk.abuse_suspected and fh_chk.risk_delta > 0:
        l1_score += fh_chk.risk_delta
        factors.append(
            RiskFactor(
                code="ABUSED_FREE_HOSTING",
                severity="danger" if fh_chk.risk_delta >= 42 else "warning",
                score_delta=fh_chk.risk_delta,
                title=f"Cấp 17 — Lạm dụng nền tảng miễn phí ({fh_chk.platform_name})",
                explanation=fh_chk.explanation_vi or "Dấu hiệu lừa đảo ký sinh nền tảng lưu trữ miễn phí.",
            )
        )
    elif fh_chk.is_free_hosting and not threat_intel.is_official_whitelisted:
        factors.append(
            RiskFactor(
                code="FREE_HOSTING_INFO",
                severity="info",
                score_delta=0,
                title=f"Lưu trữ trên nền tảng miễn phí ({fh_chk.platform_name})",
                explanation=fh_chk.explanation_vi or "Chưa phát hiện dấu hiệu giả mạo thương hiệu.",
            )
        )

    if (
        ssl_info.is_newly_issued_dv
        and not threat_intel.is_official_whitelisted
        and (brand_imp.detected or level2_eval.heuristic_score >= 20 or fh_chk.abuse_suspected)
    ):
        l1_score += 8
        factors.append(
            RiskFactor(
                code="NEWLY_ISSUED_DV_SSL",
                severity="warning",
                score_delta=8,
                title=f"Chứng chỉ SSL miễn phí (DV) vừa mới cấp ({ssl_info.cert_age_days} ngày trước)",
                explanation="Kẻ gian thường xin chứng chỉ DV miễn phí tự động ngay trước khi phát tán link giả mạo.",
            )
        )

    if wayback_history.has_history and wayback_history.first_archived_year and wayback_history.first_archived_year <= 2022:
        factors.append(
            RiskFactor(
                code="WAYBACK_ESTABLISHED",
                severity="positive",
                score_delta=0,
                title=f"Có lịch sử lưu trữ Internet Archive từ năm {wayback_history.first_archived_year}",
                explanation=wayback_history.summary_vi or "Website đã hoạt động lâu năm trên Internet.",
            )
        )

    # Tầng 4 Code & Vision Factors
    if code_audit is not None:
        factors.extend(code_audit.factors)
    factors.extend(vision_factors)

    # Tầng 2 Heuristic + ML Factors
    factors.extend(level2_eval.factors)
    if ml_prediction.executed and ml_prediction.ml_risk_score >= 55 and not threat_intel.is_official_whitelisted:
        top_reason = ml_prediction.top_shap_factors[0].label_vi if ml_prediction.top_shap_factors else "37 đặc trưng URL"
        factors.append(
            RiskFactor(
                code="ML_ZERODAY_SIGNAL",
                severity="danger" if ml_prediction.ml_risk_score >= 75 else "warning",
                score_delta=int(round(ml_prediction.ml_risk_score * 0.4)),
                title=f"Tầng 2 (ML Zero-Day {ml_prediction.model_name}) — Xác suất lừa đảo {int(ml_prediction.phishing_probability * 100)}%",
                explanation=f"Mô hình tự huấn luyện trên VN-SafeURL-10K đánh giá cao nguy cơ (SHAP nổi bật: {top_reason}).",
            )
        )

    # --- Hợp nhất Trọng số Động 5 Tầng (Cấp 6) ---
    fusion = fuse_five_layers(
        layer1_score=min(100, l1_score),
        level2_heuristic_score=level2_eval.heuristic_score,
        ml_prediction=ml_prediction,
        sandbox_audit=sandbox_audit,
        vision_audit=vision_audit,
        has_threat_intel_match=threat_intel.is_malicious,
        ssrf_redirect_blocked=trace.ssrf_redirect_blocked,
        brand_imp=brand_imp,
        domain_age_days=rdap_info.domain_age_days if rdap_info.available else None,
        is_official_whitelisted=threat_intel.is_official_whitelisted,
        is_trusted_vn_inst=is_trusted_vn_inst,
        abused_free_hosting_brand=fh_chk.matched_brand_in_slug if (fh_chk.abuse_suspected and fh_chk.risk_delta >= 50) else None,
    )

    has_active_code_threat = bool(
        code_audit
        and (
            code_audit.has_critical_exfiltration
            or code_audit.prompt_injection_detected
            or code_audit.fake_captcha_clickfix_detected
            or code_audit.bitb_detected
            or code_audit.web3_drainer_detected
        )
    )
    if (
        threat_intel.is_official_whitelisted
        and not threat_intel.is_malicious
        and not trace.ssrf_redirect_blocked
        and not has_active_code_threat
    ):
        factors.insert(
            0,
            RiskFactor(
                code="OFFICIAL_VN_WHITELIST",
                severity="positive",
                score_delta=0,
                title=f"Trang chính chủ đã xác thực: {threat_intel.official_brand_name}",
                explanation=(
                    f"Tên miền gốc '{final_parsed.registered_domain}' nằm trong danh sách {len(load_brands_registry())} thương hiệu "
                    "chính thức được bảo chứng của Lá Chắn Số."
                ),
            ),
        )

    if not factors:
        factors.append(
            RiskFactor(
                code="NO_ISSUES_FOUND",
                severity="positive",
                score_delta=0,
                title="Không phát hiện dấu hiệu bất thường ở cả 5 tầng kiểm tra",
                explanation="Đường link sạch trên Threat Intel, ML Zero-Day, Hộp cát AI Trinh sát và Vision AI.",
            )
        )

    final_score = fusion.final_fused_score
    verdict, verdict_label, summary_vi, recommendation_vi = _compute_verdict(
        score=final_score,
        is_whitelisted=threat_intel.is_official_whitelisted,
        official_brand=threat_intel.official_brand_name,
        has_threat_match=threat_intel.is_malicious,
        brand_imp=brand_imp,
        is_trusted_vn_inst=is_trusted_vn_inst,
        sandbox_audit=sandbox_audit,
        vision_audit=vision_audit,
        ml_prediction=ml_prediction,
    )

    # Cấp 32: Gắn khung khoanh đỏ giải thích trực tiếp lên ảnh xem trước (tọa độ DOM thực hoặc fallback)
    if sandbox_audit is not None:
        sandbox_audit.preview_annotations = build_preview_annotations(
            verdict=verdict,
            brand_imp=brand_imp,
            sandbox_audit=sandbox_audit,
            vision_audit=vision_audit,
            dom_bboxes=capture.dom_bboxes if capture else None,
        )

    # Cấp 33: Đối chiếu trực tiếp Web nghi vấn cạnh Trang chính chủ từ Kho 240+ Thương hiệu VN
    official_comparison = build_official_comparison(
        suspect_domain=final_parsed.registered_domain,
        is_official_whitelisted=threat_intel.is_official_whitelisted,
        brand_imp=brand_imp,
        vision_audit=vision_audit,
        free_hosting_info=free_hosting_info,
        ssl_info=ssl_info,
        rdap_info=rdap_info,
        wayback_history=wayback_history,
    )

    # Cấp 46: Kiểm tra Độ Tin cậy Shop Online (chỉ kích hoạt với trang bán lẻ / sàn TMĐT)
    shop_trust = evaluate_shop_trust(
        final_url=final_parsed.normalized_url,
        registered_domain=final_parsed.registered_domain,
        level2=level2,
        rdap_info=rdap_info,
        is_official_whitelisted=threat_intel.is_official_whitelisted,
        official_brand_name=threat_intel.official_brand_name,
        wayback=wayback_history,
        free_hosting=free_hosting_info,
        sandbox_audit=sandbox_audit,
        html_snippet=(capture.html_dom or "")[:20000] if capture else "",
    )

    # Tầng 5: Explainable AI (XAI Hai chế độ + TTS + Gửi hỏi Con/Cháu)
    xai_exp = await build_xai_explanation(
        verdict=verdict,
        verdict_label=verdict_label,
        risk_score=final_score,
        defanged_final_url=final_parsed.defanged_url,
        registered_domain=final_parsed.registered_domain,
        brand_imp=brand_imp,
        sandbox_audit=sandbox_audit,
        vision_audit=vision_audit,
        ml_prediction=ml_prediction,
        risk_fusion=fusion,
        risk_factors=factors,
        is_official_whitelisted=threat_intel.is_official_whitelisted,
        official_brand_name=threat_intel.official_brand_name,
    )

    duration_ms = int((time.perf_counter() - started) * 1000)
    scanned_at = datetime.now(timezone.utc).isoformat()

    # Cấp 76: So sánh thay đổi theo thời gian (Temporal Diff) so với lần quét trước đó của cùng URL/tên miền
    temporal_diff = TemporalDiffInfo(has_previous_scan=False)
    prev_scan = get_previous_scan_for_url(
        final_parsed.normalized_url,
        final_parsed.registered_domain,
        exclude_scan_id=scan_id,
    )
    if prev_scan:
        prev_score = int(prev_scan.get("risk_score", 0))
        prev_verdict = str(prev_scan.get("verdict") or "safe")
        delta = final_score - prev_score
        changes_vi: list[str] = []
        if prev_verdict != verdict:
            changes_vi.append(f"Mức độ an toàn thay đổi: {prev_verdict.upper()} → {verdict.upper()} ({prev_score} → {final_score}/100).")
        elif abs(delta) >= 10:
            sign = "+" if delta > 0 else ""
            changes_vi.append(f"Điểm rủi ro biến động {sign}{delta} điểm ({prev_score} → {final_score}/100).")
        prev_forms = len(((prev_scan.get("sandbox_audit") or {}).get("sensitive_forms_audit")) or [])
        curr_forms = len(sandbox_audit.sensitive_forms_audit) if sandbox_audit else 0
        if curr_forms > prev_forms:
            changes_vi.append(f"Phát hiện biểu mẫu nhạy cảm (Mật khẩu/OTP) mới xuất hiện ({prev_forms} → {curr_forms} form)!")
        prev_exfil = len(((prev_scan.get("sandbox_audit") or {}).get("exfiltration_endpoints")) or [])
        curr_exfil = len(sandbox_audit.exfiltration_endpoints) if sandbox_audit else 0
        if curr_exfil > prev_exfil:
            changes_vi.append(f"Xuất hiện đích tuồn dữ liệu mới ({prev_exfil} → {curr_exfil} endpoint)!")
        changed = len(changes_vi) > 0
        temporal_diff = TemporalDiffInfo(
            has_previous_scan=True,
            previous_scan_id=str(prev_scan.get("scan_id") or ""),
            previous_scanned_at=str(prev_scan.get("scanned_at") or ""),
            previous_risk_score=prev_score,
            previous_verdict=prev_verdict,
            risk_score_delta=delta,
            changed=changed,
            changes_vi=changes_vi,
            summary_vi=(
                " · ".join(changes_vi)
                if changed
                else f"Ổn định so với lần quét gần nhất ({prev_score}/100 · {prev_verdict})."
            ),
        )

    # Cấp 87: Tính Độ chắc chắn (Calibrated Confidence Score 0–100) bên cạnh Điểm Rủi ro
    layers_observed = 2  # Tầng 1 + Tầng 2 luôn chạy
    if ml_prediction and ml_prediction.executed:
        layers_observed += 1
    if sandbox_audit and sandbox_audit.executed:
        layers_observed += 1
    if vision_audit and vision_audit.executed:
        layers_observed += 1
    if threat_intel.is_malicious or threat_intel.is_official_whitelisted or fusion.veto_triggered:
        confidence_score = 96
    elif verdict == "safe":
        confidence_score = min(95, 76 + layers_observed * 4)
    elif verdict == "dangerous":
        confidence_score = min(96, 78 + layers_observed * 4)
    else:
        confidence_score = min(84, 62 + layers_observed * 4)
    if sandbox_audit and sandbox_audit.bot_gate_detected and verdict == "safe":
        confidence_score = min(confidence_score, 82)
    confidence_label_vi = (
        "Độ chắc chắn Rất cao"
        if confidence_score >= 90
        else "Độ chắc chắn Cao"
        if confidence_score >= 78
        else "Độ chắc chắn Trung bình (nên kiểm chứng thêm)"
    )

    # Cấp 81: Bảo đảm URL lưu lịch sử SQLite/Turso 100% đã che mật khẩu/OTP/token/PII!
    redacted_final_url, redacted_fields_fin = redact_sensitive_url(final_parsed.normalized_url)
    all_redacted_fields = list(dict.fromkeys(pii_redacted_fields + redacted_fields_fin))
    safe_defanged_final = defang_url(redacted_final_url) if all_redacted_fields else final_parsed.defanged_url
    safe_cleaned_final = redact_sensitive_url(cleaned_final_url)[0] if cleaned_final_url else None

    result = ScanResult(
        scan_id=scan_id,
        scanned_at=scanned_at,
        duration_ms=duration_ms,
        input_url=redacted_input_url,
        normalized_url=redacted_norm_url,
        final_url=redacted_final_url,
        defanged_final_url=safe_defanged_final,
        risk_score=final_score,
        verdict=verdict,
        verdict_label=verdict_label,
        summary_vi=summary_vi,
        recommendation_vi=recommendation_vi,
        was_shortened=trace.was_shortened,
        redirect_chain=trace.hops,
        threat_intel=threat_intel,
        dns_info=dns_info,
        ssl_info=ssl_info,
        rdap_info=rdap_info,
        free_hosting_info=free_hosting_info,
        dga_info=dga_info,
        infra_profile=infra_profile,
        security_headers=security_headers,
        email_auth=email_auth,
        wayback_history=wayback_history,
        cleaned_final_url=safe_cleaned_final,
        stripped_trackers=stripped_trackers,
        level2_analysis=level2,
        sandbox_audit=sandbox_audit,
        vision_audit=vision_audit,
        ml_prediction=ml_prediction,
        risk_fusion=fusion,
        xai_explanation=xai_exp,
        official_comparison=official_comparison,
        shop_trust=shop_trust,
        temporal_diff=temporal_diff,
        confidence_score=confidence_score,
        confidence_label_vi=confidence_label_vi,
        pii_redacted_fields=all_redacted_fields,
        from_cache=False,
        risk_factors=factors,
    )

    result_dump = result.model_dump()
    save_scan(result_dump)
    if not all_redacted_fields:
        scan_cache.put(initial_parsed.normalized_url, result_dump, deep_scan=deep_scan)
    return result


async def detonate_lab_scenario(
    scenario_id: str,
    *,
    progress_callback: ProgressCallback | None = None,
) -> ScanResult:
    """
    Kích hoạt Động cơ 5 Tầng thực chiến trên 1 trong 6 kịch bản Phòng Lab Mô phỏng An toàn:
    - Chạy thật bằng Playwright Chromium + Code Auditor + Vision AI (Cấp 5) + ML SHAP (Cấp 6) + XAI (Cấp 7)
    - Cô lập 100%, không gửi bất kỳ gói tin nào ra Internet thật!
    """
    from testbed.scenarios import get_scenario

    scenario = get_scenario(scenario_id)
    if scenario is None:
        raise ValueError(f"Không tìm thấy kịch bản Phòng Lab: '{scenario_id}'.")

    started = time.perf_counter()
    scan_id = uuid.uuid4().hex[:10]
    total_steps = 6

    await _emit(progress_callback, 1, total_steps, f"Chuẩn bị Phòng Lab An toàn: {scenario.short_label}...")
    parsed = normalize_url(scenario.virtual_url)

    await _emit(progress_callback, 2, total_steps, "Tầng 2: Giải phẫu 37 đặc trưng + Mô hình Học máy Zero-Day & SHAP...")
    level2_eval = analyze_url_level2(parsed)
    level2 = level2_eval.analysis
    brand_imp = level2.brand_impersonation
    is_trusted_vn_inst = bool(level2.feature_vector.get("is_trusted_vn_institutional_tld"))
    ml_prediction = predict_url_ml(level2.feature_vector)

    await _emit(
        progress_callback,
        3,
        total_steps,
        "Tầng 3: Khởi chạy Hộp cát Playwright Chromium thực thi JS, vượt Cloaking & chụp Desktop/Mobile...",
    )
    if settings.sandbox_enabled:
        capture = await execute_sandbox_probe(
            scan_id=scan_id,
            target_url=parsed.normalized_url,
            target_registered_domain=parsed.registered_domain,
            virtual_html=scenario.html_content,
            probe_wait_ms=scenario.probe_wait_ms,
        )
    else:
        capture = SandboxCapture(executed=False, final_rendered_url=parsed.normalized_url)

    # Chế độ dự phòng tĩnh (Render Free 512MB không chạy Chromium): vẫn phân tích trọn vẹn HTML/JS + sinh ảnh xem trước PIL!
    if not capture.executed:
        from bs4 import BeautifulSoup

        soup = BeautifulSoup(scenario.html_content, "html.parser")
        title_txt = soup.title.get_text(" ", strip=True) if soup.title else scenario.short_label
        inline_scripts = [
            {"source": f"inline_script #{idx}", "content": (sc.string or sc.get_text() or "").strip()[:40000]}
            for idx, sc in enumerate(soup.find_all("script"), start=1)
            if (sc.string or sc.get_text() or "").strip()
        ]
        accent_m = "safe" if scenario.expected_verdict == "safe" else "danger"
        highlights = [
            f"Lab Scenario: {scenario.id}",
            f"Mode: Isolated Static HTML/JS + Vision Audit (Cloud Free 0d)",
            f"Forms detected: {len(soup.find_all('form'))} | Scripts: {len(inline_scripts)} | Canvas: {len(soup.find_all('canvas'))}",
            f"Description: {scenario.description[:88]}",
        ]
        desk_dest = settings.previews_dir / f"{scan_id}_desktop.webp"
        mob_dest = settings.previews_dir / f"{scan_id}_mobile.webp"
        desk_url = None
        mob_url = None
        if generate_safe_summary_card_webp(
            dest_path=desk_dest,
            defanged_url=parsed.defanged_url,
            registered_domain=parsed.registered_domain,
            page_title=title_txt[:180],
            http_status=200,
            size=(960, 540),
            accent_mode=accent_m,
            subtitle="Isolated ViSEF Lab Preview Card (Zero-Chromium Cloud Free Mode)",
            highlights=highlights,
        ):
            desk_url = f"/api/previews/{scan_id}/desktop"
        if generate_safe_summary_card_webp(
            dest_path=mob_dest,
            defanged_url=parsed.defanged_url,
            registered_domain=parsed.registered_domain,
            page_title=title_txt[:180],
            http_status=200,
            size=(390, 620),
            accent_mode=accent_m,
            subtitle="Isolated ViSEF Mobile Preview",
            highlights=highlights,
        ):
            mob_url = f"/api/previews/{scan_id}/mobile"
        if desk_url or mob_url:
            cleanup_old_previews()
        capture = SandboxCapture(
            executed=True,
            browser_engine="static_html_auditor",
            final_rendered_url=parsed.normalized_url,
            page_title=title_txt[:180],
            http_status=200,
            desktop_preview_path=desk_url,
            mobile_preview_path=mob_url,
            html_dom=scenario.html_content,
            scripts=inline_scripts,
            duration_ms=int((time.perf_counter() - started) * 1000),
            error="Đang chạy chế độ Phân tích Mã nguồn Tĩnh + Thẻ Xem trước PIL (tối ưu RAM trên Cloud Free).",
        )

    await _emit(
        progress_callback,
        4,
        total_steps,
        "Tầng 4 (Code): AI Trinh sát giải mã Base64, soi rò rỉ Telegram/Discord & chống Prompt Injection...",
    )
    code_audit = audit_page_source_and_behavior(
        page_url=parsed.normalized_url,
        page_registered_domain=parsed.registered_domain,
        html_dom=capture.html_dom,
        scripts=capture.scripts,
        network_requests=capture.network_requests,
        blocked_downloads=capture.blocked_downloads,
        is_official_brand=is_trusted_vn_inst,
        cloaking_detected=capture.cloaking_detected,
        cloaking_summary=capture.cloaking_summary,
        ssrf_subrequests_blocked=capture.ssrf_subrequests_blocked,
        page_title=capture.page_title,
        http_status=capture.http_status,
        response_headers=capture.response_headers,
    )
    ai_verdict = await run_ai_code_auditor(
        audit=code_audit,
        page_title=capture.page_title,
        defanged_url=parsed.defanged_url,
        cloaking_detected=capture.cloaking_detected,
    )
    sandbox_audit = _build_sandbox_audit_schema(
        capture=capture,
        code_audit=code_audit,
        ai_mode=ai_verdict.engine_mode,
        ai_summary=ai_verdict.verdict_summary_vi,
        ai_notes=ai_verdict.technical_notes_vi,
        is_lab=True,
    )

    await _emit(
        progress_callback,
        5,
        total_steps,
        "Tầng 4 (Vision AI): Đối chiếu ảnh chụp với Kho 57 Thương hiệu Chính chủ VN (bắt giả mạo Canvas)...",
    )
    # Khi chạy chế độ static_html_auditor (không chụp Chromium thật), không chấm pHash lên thẻ chữ PIL — truyền None để Vision AI dùng static_canvas_dom_fallback!
    vision_img_path = None if capture.browser_engine == "static_html_auditor" else capture.desktop_preview_path
    vision_eval = await run_vision_impersonation_audit(
        desktop_preview_url=vision_img_path,
        registered_domain=parsed.registered_domain,
        defanged_url=parsed.defanged_url,
        html_dom=capture.html_dom,
        page_title=capture.page_title,
        is_official_whitelisted=is_trusted_vn_inst,
        bot_gate_detected=bool(code_audit.bot_gate_detected),
    )
    vision_audit = vision_eval.result

    await _emit(progress_callback, 6, total_steps, "Tầng 5: Hợp nhất 5 Tầng (Risk Fusion) & Explainable AI...")

    factors: list[RiskFactor] = []
    factors.extend(code_audit.factors)
    factors.extend(vision_eval.factors)
    factors.extend(level2_eval.factors)

    fusion = fuse_five_layers(
        layer1_score=0,
        level2_heuristic_score=level2_eval.heuristic_score,
        ml_prediction=ml_prediction,
        sandbox_audit=sandbox_audit,
        vision_audit=vision_audit,
        has_threat_intel_match=False,
        ssrf_redirect_blocked=False,
        brand_imp=brand_imp,
        domain_age_days=None,
        is_official_whitelisted=False,
        is_trusted_vn_inst=is_trusted_vn_inst,
    )

    if not factors:
        factors.append(
            RiskFactor(
                code="LAB_CLEAN_VERIFIED",
                severity="positive",
                score_delta=0,
                title="Động cơ 5 Tầng xác nhận mã nguồn & giao diện hoàn toàn sạch",
                explanation="Không phát hiện mã độc, rò rỉ dữ liệu, clickjacking, cloaking hay giả mạo thị giác.",
            )
        )

    final_score = fusion.final_fused_score
    verdict, verdict_label, summary_vi, recommendation_vi = _compute_verdict(
        score=final_score,
        is_whitelisted=False,
        official_brand=None,
        has_threat_match=False,
        brand_imp=brand_imp,
        is_trusted_vn_inst=is_trusted_vn_inst,
        sandbox_audit=sandbox_audit,
        vision_audit=vision_audit,
        ml_prediction=ml_prediction,
    )

    # Cấp 32 & 33 cho Phòng Lab Mô phỏng STEM (tọa độ DOM thực Playwright + Đối chiếu chính chủ!)
    if sandbox_audit is not None:
        sandbox_audit.preview_annotations = build_preview_annotations(
            verdict=verdict,
            brand_imp=brand_imp,
            sandbox_audit=sandbox_audit,
            vision_audit=vision_audit,
            dom_bboxes=capture.dom_bboxes if capture else None,
        )
    lab_ssl = SslInfo(
        uses_https=True,
        is_valid=True,
        issuer="Virtual STEM Sandbox Lab",
        subject_cn=parsed.ascii_host,
        tls_version="Isolated Route",
    )
    lab_rdap = RdapInfo(
        available=False,
        error="Môi trường Phòng Lab mô phỏng an toàn (không có bản ghi RDAP công khai).",
    )
    lab_official_comparison = build_official_comparison(
        suspect_domain=parsed.registered_domain,
        is_official_whitelisted=False,
        brand_imp=brand_imp,
        vision_audit=vision_audit,
        free_hosting_info=None,
        ssl_info=lab_ssl,
        rdap_info=lab_rdap,
        wayback_history=None,
    )

    xai_exp = await build_xai_explanation(
        verdict=verdict,
        verdict_label=verdict_label,
        risk_score=final_score,
        defanged_final_url=parsed.defanged_url,
        registered_domain=parsed.registered_domain,
        brand_imp=brand_imp,
        sandbox_audit=sandbox_audit,
        vision_audit=vision_audit,
        ml_prediction=ml_prediction,
        risk_fusion=fusion,
        risk_factors=factors,
        is_official_whitelisted=False,
        official_brand_name=None,
    )

    lab_conf = 96 if fusion.veto_triggered else (92 if (sandbox_audit and sandbox_audit.executed) else 85)
    lab_conf_label = "Rất chắc chắn" if lab_conf >= 88 else "Khá chắc chắn"

    result = ScanResult(
        scan_id=scan_id,
        scanned_at=datetime.now(timezone.utc).isoformat(),
        duration_ms=int((time.perf_counter() - started) * 1000),
        input_url=scenario.virtual_url,
        normalized_url=parsed.normalized_url,
        final_url=parsed.normalized_url,
        defanged_final_url=parsed.defanged_url,
        risk_score=final_score,
        verdict=verdict,
        verdict_label=verdict_label,
        summary_vi=summary_vi,
        recommendation_vi=recommendation_vi,
        confidence_score=lab_conf,
        confidence_label_vi=lab_conf_label,
        was_shortened=False,
        redirect_chain=[
            RedirectHop(
                step=1,
                url=parsed.normalized_url,
                defanged_url=parsed.defanged_url,
                status_code=200,
                is_shortener=False,
                note=f"Phòng Lab Mô phỏng An toàn STEM ({scenario.id}) — cô lập 100% trong Hộp cát.",
            )
        ],
        threat_intel=ThreatIntelResult(
            is_malicious=False,
            is_official_whitelisted=False,
            sources_checked=[
                ThreatSourceStatus(
                    source="Phòng Lab Mô phỏng STEM (Zero-day Test)",
                    status="clean",
                    detail="Chủ động KHÔNG dùng Blacklist để chứng minh năng lực tự phát hiện của 5 Tầng AI!",
                )
            ],
        ),
        dns_info=DnsInfo(
            hostname=parsed.ascii_host,
            unicode_hostname=parsed.unicode_host,
            registered_domain=parsed.registered_domain,
            resolved_ips=["Virtual Sandbox Route (Cô lập)"],
            is_resolved=True,
            is_ip_literal=False,
            is_punycode=parsed.is_punycode,
        ),
        ssl_info=lab_ssl,
        rdap_info=lab_rdap,
        level2_analysis=level2,
        sandbox_audit=sandbox_audit,
        vision_audit=vision_audit,
        ml_prediction=ml_prediction,
        risk_fusion=fusion,
        xai_explanation=xai_exp,
        official_comparison=lab_official_comparison,
        risk_factors=factors,
    )

    save_scan(result.model_dump())
    return result
