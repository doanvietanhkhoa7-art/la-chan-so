"""Điểm khởi chạy ứng dụng FastAPI — Lá Chắn Số v2.0 (100 / 100 Cấp · ViSEF THPT 2027)."""

from __future__ import annotations

import asyncio
import csv
import io
import ipaddress
import json
import re
import sys
import time
import zipfile
from collections import Counter
from contextlib import asynccontextmanager
from typing import Literal

from fastapi import FastAPI, File, Form, Header, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles

from app.core.ai_router import get_ai_runtime_status
from app.core.config import settings
from app.core.gemini_client import gemini_health, ping_gemini_connection
from app.core.metrics import metrics
from app.core.rate_limit import api_rate_limiter
from app.core.security import InvalidUrlError, UnsafeTargetError, defang_url, normalize_url
from app.db.database import get_feed_summary, get_recent_scans, get_scan_by_id, init_db
from app.db.turso_sync import (
    flush_turso_queue,
    get_db_persistence_status,
    hydrate_local_from_turso,
    is_turso_configured,
    push_local_to_turso,
    turso_state,
)
from app.models.schemas import (
    AbTrialSubmitRequest,
    ApiKeyIssueRequest,
    BatchScanRequest,
    BrandRegistrySummary,
    CallTextAnalyzeRequest,
    CommunityRadarResponse,
    CommunityReportRequest,
    CommunityReportResponse,
    CtIngestRequest,
    CtPollRequest,
    EmergencyTriageRequest,
    FamilyAlertDispatchRequest,
    FamilyConfirmRequest,
    FamilyPairRequest,
    FeedStatusResponse,
    FileAuditResult,
    FpDisputeRequest,
    HealthResponse,
    JobScamRequest,
    LabScenarioSummary,
    Level2AnalysisResult,
    LinkBatchAuditRequest,
    OcrExtractResult,
    QrScanResult,
    QuickCheckRequest,
    SafetyQaRequest,
    ScamAnalysisResult,
    ScamAnalyzeRequest,
    ScanFeedbackRequest,
    ScanHistoryItem,
    ScanRequest,
    ScanResult,
    SimulatorSubmitRequest,
    SurveySubmitRequest,
    WatchlistCreateRequest,
)
from app.services.ab_experiment_service import (
    get_ab_experiment_statistics,
    get_ab_scenarios_public,
    submit_ab_experiment_trial,
)
from app.services.brand_detector import get_official_domain_map, load_brands_registry
from app.services.bulletins_service import get_official_bulletins
from app.services.call_audio_auditor import (
    CALL_DEMO_SCRIPTS,
    MAX_CALL_AUDIO_BYTES,
    analyze_call_audio_or_transcript,
)
from app.services.community_service import (
    get_scam_radar,
    list_community_reputation_board,
    submit_community_report,
)
from app.services.ct_monitor import (
    ct_stream_worker,
    evaluate_ct_certificate_event,
    get_ct_monitor_status,
    get_recent_ct_alerts,
    poll_crtsh_live,
    run_ct_demo_burst,
)
from app.services.eml_auditor import MAX_EML_BYTES, audit_eml_bytes, build_demo_eml_sample
from app.services.emergency_service import (
    generate_family_passphrase_card,
    get_android_spyware_removal_guide,
    list_bank_hotlines,
    triage_emergency,
)
from app.services.family_alert_service import (
    confirm_family_pairing,
    create_family_pairing,
    dispatch_family_red_alert,
    list_family_pairings,
)
from app.services.feature_extractor import FEATURE_NAMES, analyze_url_level2
from app.services.feedback_service import get_feedback_stats, submit_scan_feedback
from app.services.file_auditor import (
    MAX_FILE_AUDIT_BYTES,
    audit_uploaded_file_bytes,
    build_demo_sample_file,
)
from app.services.forensic_report import build_forensic_evidence_pack, build_takedown_draft
from app.services.bill_auditor import audit_transfer_bill_image, generate_demo_tampered_bill_bytes
from app.services.fake_news_auditor import analyze_fake_news_text
from app.services.image_forensics import inspect_image_editing_signals
from app.services.job_scam_auditor import audit_job_posting
from app.services.judge_qa_service import search_judge_qa
from app.services.message_link_auditor import audit_links_in_message
from app.services.ml_engine import is_ml_model_ready
from app.services.ocr_extractor import extract_ocr_links_and_phones
from app.services.open_api import (
    get_offline_demo_pack,
    issue_api_key,
    list_api_keys_meta,
    run_quick_check,
)
from app.services.qr_scanner import (
    analyze_qr_payload,
    build_demo_multi_qr_overlay_image,
    scan_qr_image_bytes,
)
from app.services.safety_qa_assistant import ask_safety_assistant
from app.services.scan_cache import scan_cache
from app.services.scam_analyzer import analyze_scam_message_or_image
from app.services.scanner import detonate_lab_scenario, scan_url
from app.services.simulator_service import (
    evaluate_simulator_submission,
    get_simulator_leaderboard,
    get_simulator_questions_public,
)
from app.services.survey_service import (
    export_survey_csv,
    get_survey_statistics,
    submit_survey_response,
)
from app.services.telegram_bot import handle_telegram_update
from app.services.threat_intel import (
    get_feeds_status,
    needs_feed_sync,
    seed_demo_threats,
    sync_remote_feeds,
)
from app.services.vision_auditor import load_brand_vault
from app.services.watchlist_and_dispute import (
    add_watchlist_domain,
    compute_scam_surge_24h,
    get_audience_playbooks,
    get_impact_transparency_stats,
    list_fp_disputes,
    list_watchlist_domains,
    submit_fp_dispute,
)

if str(settings.repo_root) not in sys.path:
    sys.path.insert(0, str(settings.repo_root))

SCAN_ID_RE = re.compile(r"^[a-f0-9]{10}$")
MAX_UPLOAD_BYTES = 6 * 1024 * 1024  # 6 MB giới hạn an toàn chống DoS bộ nhớ
_SERVER_STARTED_AT = time.monotonic()


async def _background_startup_sync() -> None:
    try:
        if needs_feed_sync():
            await sync_remote_feeds()
    except Exception:
        pass


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    # Cấp 12: Kéo toàn bộ 6 bảng dữ liệu bền vững từ Turso Cloud về SQLite cục bộ nếu đã cấu hình
    if is_turso_configured():
        await asyncio.to_thread(hydrate_local_from_turso)
    seed_demo_threats()
    settings.previews_dir.mkdir(parents=True, exist_ok=True)
    # Làm nóng Brand Vault & ML Model vào RAM ngay khi khởi động
    load_brand_vault()
    is_ml_model_ready()
    sync_task = None
    if settings.auto_sync_on_startup:
        sync_task = asyncio.create_task(_background_startup_sync())
    if settings.ct_auto_start_worker:
        await ct_stream_worker.start()
    try:
        yield
    finally:
        await ct_stream_worker.stop()
        if sync_task and not sync_task.done():
            sync_task.cancel()
        await asyncio.to_thread(flush_turso_queue, 5.0)


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description=(
        "Hệ thống Phòng vệ & Trinh sát Đường dẫn Đa tầng Ứng dụng AI (Dự án STEM / ViSEF THPT 2027 — Lá Chắn Số v2.1 Champion Edition · 100 / 100 Cấp). "
        "Động cơ 5 Tầng: Tầng 1 Threat Intel (151k+) + Tầng 2 37 Đặc trưng, 244 Thương hiệu VN & ML Zero-Day (XGBoost + SHAP) + "
        "Tầng 3 Hộp cát Playwright / PIL Cloud Preview + Tầng 4 AI Trinh sát Mã nguồn (Deobfuscation 5 tầng, SimHash, BitB, Web3, Form Audit) & Vision AI (57 Brand Vault) + "
        "Tầng 5 Risk Fusion, Explainable AI Giọng nói, Omni-Drop, Soi Bill Giả ELA, Sơ đồ SVG Kill-Chain, 42 Tổng đài Khẩn cấp, Extension v2.0, Pháp chứng SHA-256 / PDF A4 & Judge Cockpit."
    ),
    lifespan=lifespan,
)

app.add_middleware(GZipMiddleware, minimum_size=500)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Cho phép Chrome Extension MV3 & Widget nhúng trường học gọi Open API công khai
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    """v2.1: Gắn trọn bộ 6 HTTP Security Headers chuẩn phòng thủ A+ cho mọi phản hồi."""
    response = await call_next(request)
    path = request.url.path or ""
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), geolocation=(), payment=(), usb=()")
    response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    if path.startswith("/docs") or path.startswith("/redoc"):
        csp = (
            "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data: https://fastapi.tiangolo.com; "
            "frame-ancestors 'self'; object-src 'none'; base-uri 'self'"
        )
    else:
        csp = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com data:; "
            "img-src 'self' data: blob:; "
            "connect-src 'self'; "
            "frame-ancestors 'self'; "
            "object-src 'none'; "
            "base-uri 'self'"
        )
    response.headers.setdefault("Content-Security-Policy", csp)
    return response


def _is_trusted_proxy(host: str) -> bool:
    """Cho phép tin cậy CF-Connecting-IP / X-Forwarded-For khi đi qua Cloudflare Tunnel / Reverse Proxy nội bộ."""
    if not host or host in {"127.0.0.1", "::1", "localhost", "testclient"}:
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or ip.is_private
    except ValueError:
        return False


def _is_private_or_loopback_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str.strip())
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
    except ValueError:
        return False


def _extract_client_ip(request: Request) -> str:
    peer = request.client.host if request.client else "unknown"
    if _is_trusted_proxy(peer):
        if settings.trust_cloudflare_proxy:
            cf_ip = (request.headers.get("cf-connecting-ip") or "").strip()
            if cf_ip and len(cf_ip) <= 64:
                return cf_ip
        xff = (request.headers.get("x-forwarded-for") or "").strip()
        if xff:
            # Lấy phần tử ngoài cùng bên phải không phải IP proxy nội bộ (chống giả mạo X-Forwarded-For đầu chuỗi!)
            parts = [p.strip() for p in xff.split(",") if p.strip() and len(p.strip()) <= 64]
            for cand in reversed(parts):
                if not _is_private_or_loopback_ip(cand):
                    return cand
            if parts:
                return parts[-1]
    return peer


@app.middleware("http")
async def observability_and_rate_limit_middleware(request: Request, call_next):
    t0 = time.perf_counter()
    path = request.url.path

    if settings.rate_limit_enabled and path.startswith("/api/") and path != "/api/ping":
        client_ip = _extract_client_ip(request)
        allowed, remaining, reset_s = api_rate_limiter.check(client_ip)
        if not allowed:
            metrics.inc("rate_limited_total")
            return JSONResponse(
                status_code=429,
                content={
                    "detail": {
                        "error_code": "RATE_LIMITED",
                        "message": f"Bạn gửi yêu cầu quá nhanh. Vui lòng thử lại sau {reset_s} giây.",
                    }
                },
                headers={
                    "Retry-After": str(reset_s),
                    "X-RateLimit-Limit": str(api_rate_limiter.max_requests),
                    "X-RateLimit-Remaining": "0",
                },
            )
    else:
        remaining = api_rate_limiter.max_requests

    response = await call_next(request)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    metrics.record_request(elapsed_ms)
    if path.startswith("/api/"):
        response.headers["X-RateLimit-Limit"] = str(api_rate_limiter.max_requests)
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        response.headers["X-Response-Time-Ms"] = f"{elapsed_ms:.1f}"
    return response


if settings.static_dir.exists():
    app.mount("/static", StaticFiles(directory=str(settings.static_dir)), name="static")


def _sse_pack(event: str, data: dict) -> str:
    return f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"


@app.get("/", include_in_schema=False)
async def serve_web_mvp():
    index_path = settings.static_dir / "index.html"
    if not index_path.exists():
        return {"message": "Lá Chắn Số API đang hoạt động. Truy cập /docs để xem Swagger UI."}
    return FileResponse(str(index_path))


@app.get("/sw.js", include_in_schema=False)
async def serve_service_worker():
    sw_path = settings.static_dir / "sw.js"
    if not sw_path.exists():
        raise HTTPException(status_code=404, detail="Service Worker không tồn tại.")
    return FileResponse(
        str(sw_path),
        media_type="application/javascript",
        headers={"Cache-Control": "no-cache, no-store, must-revalidate"},
    )


@app.get("/widget-demo", include_in_schema=False)
async def serve_widget_demo():
    demo_path = settings.static_dir / "widget-demo.html"
    if not demo_path.exists():
        raise HTTPException(status_code=404, detail="Trang demo Widget không tồn tại.")
    return FileResponse(str(demo_path))


# ======================== SYSTEM & OBSERVABILITY ========================


@app.get("/api/ping", tags=["Level 13 - Keep-Alive & Warmup"])
async def warmup_ping() -> dict:
    """Endpoint giữ ấm siêu nhẹ (< 2ms, miễn rate-limit) cho lịch ping 07:00–23:00 VN & đánh thức máy chủ."""
    return {
        "ok": True,
        "status": "awake",
        "uptime_seconds": round(time.monotonic() - _SERVER_STARTED_AT, 1),
        "db_persistence_mode": "turso_cloud" if is_turso_configured() else "local_sqlite",
    }


@app.get("/api/health", response_model=HealthResponse, tags=["System"])
async def health_check() -> HealthResponse:
    total, _ = get_feed_summary()
    brands = load_brands_registry()
    vault = load_brand_vault()
    return HealthResponse(
        status="ok",
        app_name=settings.app_name,
        version=settings.app_version,
        level="Cấp 35 / 100 — Lá Chắn Số v1.5.1 (244 Thương hiệu VN · Khoanh đỏ Ảnh · Đối chiếu Chính chủ · OCR Tách Link/SĐT · VietQR EMVCo & QR Dán đè · Kiểm toán 25 điểm)",
        threat_entries_loaded=total,
        brands_protected=len(brands),
        features_extracted=len(FEATURE_NAMES),
        vision_vault_brands=len(vault),
        ml_model_loaded=is_ml_model_ready(),
        uptime_seconds=round(time.monotonic() - _SERVER_STARTED_AT, 1),
        db_persistence_mode="turso_cloud" if is_turso_configured() else "local_sqlite",
    )


@app.get("/api/db/status", tags=["Level 12 - Persistent Cloud DB"])
async def read_db_persistence_status() -> dict:
    """Kiểm tra trạng thái CSDL bền vững Cấp 12 (Turso Cloud vs SQLite cục bộ, tuyệt đối không lộ token)."""
    return get_db_persistence_status()


@app.post("/api/db/sync", tags=["Level 12 - Persistent Cloud DB"])
async def sync_db_with_cloud() -> dict:
    """Đồng bộ 2 chiều (đẩy bản ghi cục bộ lên Turso & kéo bản ghi mới từ Turso về)."""
    if not is_turso_configured():
        return {
            "ok": False,
            "configured": False,
            "message_vi": "Chưa gắn TURSO_DATABASE_URL và TURSO_AUTH_TOKEN. Xem docs/TURSO_AND_WARMUP_GUIDE.md để bật lưu trữ bền vững 0đ.",
            "status": get_db_persistence_status(),
        }
    pushed = await asyncio.to_thread(push_local_to_turso)
    hydrated = await asyncio.to_thread(hydrate_local_from_turso)
    sync_ok = bool(turso_state.connected and turso_state.last_error is None)
    return {
        "ok": sync_ok,
        "configured": True,
        "pushed_counts": pushed,
        "hydrated_counts": hydrated,
        "message_vi": (
            "Đã đồng bộ hai chiều thành công giữa SQLite cục bộ và Turso Cloud!"
            if sync_ok
            else f"Đồng bộ Turso chưa hoàn tất: {turso_state.last_error or 'Không kết nối được Turso Cloud.'}"
        ),
        "status": get_db_persistence_status(),
    }


@app.get("/api/science/phase2-audits", tags=["Level 15-16 - Live Benchmark & FPR Audit"])
async def read_phase2_audit_reports() -> dict:
    """Trả báo cáo kiểm chuẩn sống Cấp 15 (>= 2.000 mẫu) và kiểm toán báo nhầm Cấp 16 (1.000+ web Việt)."""
    reports_dir = settings.repo_root / "ml" / "reports"
    live_path = reports_dir / "live_benchmark_summary.json"
    fpr_path = reports_dir / "vn_fpr_audit.json"
    return {
        "level15_live_benchmark": json.loads(live_path.read_text(encoding="utf-8")) if live_path.exists() else None,
        "level16_vn_fpr_audit": json.loads(fpr_path.read_text(encoding="utf-8")) if fpr_path.exists() else None,
    }


@app.get("/api/science/phase3-benchmark", tags=["Level 21-30 - Phase III Scientific Benchmark"])
async def read_phase3_benchmark_report() -> dict:
    """Trả kết quả kiểm chuẩn khoa học Giai đoạn III (Cấp 21–30: Deobfuscation, SimHash, BitB, Web3, APK/PDF/Office/ZIP, DGA)."""
    p3_path = settings.repo_root / "ml" / "reports" / "phase3_benchmark.json"
    return {
        "phase3_benchmark": json.loads(p3_path.read_text(encoding="utf-8")) if p3_path.exists() else None,
    }


@app.get("/api/science/phase4a-benchmark", tags=["Level 31-35 - Phase IV-A Benchmark"])
async def read_phase4a_benchmark_report() -> dict:
    """Trả kết quả kiểm chuẩn Cấp 31–35 (244 thương hiệu, Khoanh đỏ ảnh, Đối chiếu chính chủ, OCR & VietQR EMVCo/Dán đè)."""
    p4_path = settings.repo_root / "ml" / "reports" / "phase4a_levels31_35.json"
    return {
        "phase4a_benchmark": json.loads(p4_path.read_text(encoding="utf-8")) if p4_path.exists() else None,
    }


@app.get("/api/science/phase4b-benchmark", tags=["Level 36-40 - Phase IV-B Benchmark"])
async def read_phase4b_benchmark_report() -> dict:
    """Trả kết quả kiểm chuẩn Giai đoạn IV-B (Cấp 36–40: Dấu hiệu ảnh tham khảo, Feedback H1, Survey Đợt 1, A/B H2 & Bản tin chính thống)."""
    p4b_path = settings.repo_root / "ml" / "reports" / "phase4b_levels36_40.json"
    return {
        "phase4b_benchmark": json.loads(p4b_path.read_text(encoding="utf-8")) if p4b_path.exists() else None,
    }


@app.get("/api/science/phase5-benchmark", tags=["Level 41-50 - Phase V & Live Ablation"])
async def read_phase5_benchmark_report() -> dict:
    """Trả kết quả kiểm chuẩn Giai đoạn V (Cấp 41–50) & Báo cáo Ablation M1→M5 trên Bộ Kiểm chuẩn Sống (Cấp 50)."""
    ab_path = settings.repo_root / "ml" / "reports" / "live_ablation_v15.json"
    p5_path = settings.repo_root / "ml" / "reports" / "phase5_levels41_50.json"
    return {
        "live_ablation_v15": json.loads(ab_path.read_text(encoding="utf-8")) if ab_path.exists() else None,
        "phase5_benchmark": json.loads(p5_path.read_text(encoding="utf-8")) if p5_path.exists() else None,
    }


@app.get("/api/science/master-summary", tags=["Level 69-70 - Lead-Time & Master Science Report"])
async def read_master_scientific_summary() -> dict:
    """Cấp 69–70: Trả báo cáo Đo thời gian phát hiện sớm vs GSB (Cấp 69) & Bảng tổng hợp khoa học tái lập 100% (Cấp 70)."""
    lt_path = settings.repo_root / "ml" / "reports" / "lead_time_gsb_level69.json"
    ms_path = settings.repo_root / "ml" / "reports" / "scientific_master_summary.json"
    return {
        "lead_time_gsb_level69": json.loads(lt_path.read_text(encoding="utf-8")) if lt_path.exists() else None,
        "scientific_master_summary": json.loads(ms_path.read_text(encoding="utf-8")) if ms_path.exists() else None,
    }


@app.get("/api/metrics", tags=["Level 9 - Production & Monitoring"])
async def read_runtime_metrics() -> dict:
    """Chỉ số vận hành Production thời gian thực (Uptime, RPS, P50/P95 Latency, Cache Cấp 82, Circuit Breaker Cấp 83, RAM Cấp 89)."""
    snap = metrics.snapshot()
    snap["ml_model_loaded"] = is_ml_model_ready()
    snap["vision_vault_brands"] = len(load_brand_vault())
    snap["ai_tier"] = settings.ai_tier
    snap["scan_cache"] = scan_cache.stats()
    snap["gemini_circuit"] = gemini_health.snapshot()
    return snap


@app.get("/api/ai/status", tags=["System"])
async def read_ai_status() -> dict:
    return get_ai_runtime_status()


@app.post("/api/ai/test", tags=["System"])
async def test_ai_connection() -> dict:
    """Kiểm tra nhanh kết nối `GEMINI_API_KEY` (Free hoặc Paid) ngay từ giao diện Web UI."""
    return await ping_gemini_connection()


@app.get("/api/vision/vault/summary", tags=["Level 5 - Vision AI"])
async def read_vision_vault_summary() -> dict:
    vault = load_brand_vault()
    cats = Counter(v.category for v in vault)
    return {
        "total_brands": len(vault),
        "categories": dict(cats),
        "sample_brands": [
            {"brand_id": v.brand_id, "brand_name": v.brand_name, "primary_hex": v.primary_hex, "official_domains": list(v.official_domains)}
            for v in vault[:12]
        ],
    }


@app.get("/api/ml/status", tags=["Level 6 - Machine Learning & SHAP"])
async def read_ml_status() -> dict:
    metrics_path = settings.repo_root / "ml" / "reports" / "training_metrics.json"
    ablation_path = settings.repo_root / "ml" / "reports" / "ablation_metrics.json"
    out: dict = {"ml_model_loaded": is_ml_model_ready()}
    if metrics_path.exists():
        out["training_metrics"] = json.loads(metrics_path.read_text(encoding="utf-8"))
    if ablation_path.exists():
        out["ablation_summary"] = json.loads(ablation_path.read_text(encoding="utf-8"))
    return out


# ======================== CORE 5-LAYER SCANNER (CẤP 1–6) ========================


@app.get("/api/brands/summary", response_model=BrandRegistrySummary, tags=["Level 2 - Brand Protection"])
async def read_brands_summary() -> BrandRegistrySummary:
    brands = load_brands_registry()
    domain_map = get_official_domain_map()
    cats = Counter(b.category for b in brands)
    return BrandRegistrySummary(
        total_brands=len(brands),
        total_official_domains=len(domain_map),
        categories=dict(cats),
    )


@app.get("/api/brands/directory", tags=["Level 31 - Verified Brand Directory 200+"])
async def read_brands_directory(
    q: str = Query(default="", max_length=80),
    category: str = Query(default="", max_length=40),
    limit: int = Query(default=50, ge=1, le=300),
) -> dict:
    """Tra cứu Kho 240+ Thương hiệu Chính chủ Việt Nam kèm đường link xác thực và ngày kiểm tra (Cấp 31)."""
    ql = q.strip().lower()
    cl = category.strip().lower()
    all_brands = load_brands_registry()
    matched = []
    for b in all_brands:
        if cl and b.category.lower() != cl:
            continue
        if ql and ql not in b.name.lower() and ql not in b.id and not any(ql in d for d in b.official_domains):
            continue
        matched.append(
            {
                "id": b.id,
                "name": b.name,
                "category": b.category,
                "official_domains": list(b.official_domains),
                "verified_url": b.verified_url,
                "verified_date": b.verified_date,
                "official_hotline": b.official_hotline,
                "hotline_source_url": b.hotline_source_url,
            }
        )
    return {
        "total_brands": len(all_brands),
        "matched_count": len(matched),
        "items": matched[:limit],
    }


@app.post("/api/analyze/features", response_model=Level2AnalysisResult, tags=["Level 2 - Brand Protection"])
async def analyze_features_only(payload: ScanRequest) -> Level2AnalysisResult:
    try:
        parsed = normalize_url(payload.url)
        return analyze_url_level2(parsed).analysis
    except UnsafeTargetError as exc:
        metrics.inc("ssrf_blocked_total")
        raise HTTPException(status_code=400, detail={"error_code": "SSRF_BLOCKED", "message": str(exc)}) from exc
    except InvalidUrlError as exc:
        raise HTTPException(status_code=400, detail={"error_code": "INVALID_URL", "message": str(exc)}) from exc


@app.post("/api/scan", response_model=ScanResult, tags=["Scanner"])
async def create_scan(payload: ScanRequest) -> ScanResult:
    metrics.inc("scans_total")
    try:
        return await scan_url(payload.url, deep_scan=payload.deep_scan, force_refresh=payload.force_refresh)
    except UnsafeTargetError as exc:
        metrics.inc("ssrf_blocked_total")
        raise HTTPException(status_code=400, detail={"error_code": "SSRF_BLOCKED", "message": str(exc)}) from exc
    except InvalidUrlError as exc:
        raise HTTPException(status_code=400, detail={"error_code": "INVALID_URL", "message": str(exc)}) from exc


@app.get("/api/scan/stream", tags=["Scanner"])
async def stream_scan(
    url: str = Query(..., min_length=3, max_length=2048),
    deep_scan: bool = Query(default=True),
    force_refresh: bool = Query(default=False),
):
    metrics.inc("scans_total")
    queue: asyncio.Queue[str | None] = asyncio.Queue()

    async def on_progress(step: int, total: int, message: str) -> None:
        await queue.put(
            _sse_pack(
                "progress",
                {"step": step, "total": total, "percent": int(step / max(total, 1) * 100), "message": message},
            )
        )

    async def runner() -> None:
        try:
            result = await scan_url(
                url,
                deep_scan=deep_scan,
                force_refresh=force_refresh,
                progress_callback=on_progress,
            )
            await queue.put(_sse_pack("result", result.model_dump()))
        except UnsafeTargetError as exc:
            metrics.inc("ssrf_blocked_total")
            await queue.put(_sse_pack("scan_error", {"error_code": "SSRF_BLOCKED", "message": str(exc)}))
        except InvalidUrlError as exc:
            await queue.put(_sse_pack("scan_error", {"error_code": "INVALID_URL", "message": str(exc)}))
        except Exception as exc:
            await queue.put(_sse_pack("scan_error", {"error_code": "INTERNAL_ERROR", "message": str(exc)}))
        finally:
            await queue.put(None)

    async def event_generator():
        task = asyncio.create_task(runner())
        try:
            while True:
                item = await queue.get()
                if item is None:
                    break
                yield item
        finally:
            if not task.done():
                task.cancel()

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.get("/api/previews/{scan_id}/{viewport}", tags=["Level 3 - Safe Preview"])
async def get_safe_preview_image(scan_id: str, viewport: Literal["desktop", "mobile"]):
    if not SCAN_ID_RE.match(scan_id):
        raise HTTPException(status_code=400, detail="Mã báo cáo không hợp lệ.")
    img_path = settings.previews_dir / f"{scan_id}_{viewport}.webp"
    if not img_path.exists():
        raise HTTPException(status_code=404, detail="Không tìm thấy ảnh xem trước cho lượt quét này.")
    return FileResponse(str(img_path), media_type="image/webp")


@app.get("/api/lab/scenarios", response_model=list[LabScenarioSummary], tags=["Level 4–5 - Safe STEM Lab"])
async def get_lab_scenarios() -> list[LabScenarioSummary]:
    from testbed.scenarios import list_scenarios

    return [
        LabScenarioSummary(
            id=s.id,
            title=s.title,
            short_label=s.short_label,
            defanged_url=defang_url(s.virtual_url),
            expected_verdict=s.expected_verdict,
            description=s.description,
        )
        for s in list_scenarios()
    ]


@app.post("/api/lab/detonate/{scenario_id}", response_model=ScanResult, tags=["Level 4–5 - Safe STEM Lab"])
async def run_lab_scenario(scenario_id: str) -> ScanResult:
    try:
        return await detonate_lab_scenario(scenario_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/api/lab/stream/{scenario_id}", tags=["Level 4–5 - Safe STEM Lab"])
async def stream_lab_scenario(scenario_id: str):
    queue: asyncio.Queue[str | None] = asyncio.Queue()

    async def on_progress(step: int, total: int, message: str) -> None:
        await queue.put(
            _sse_pack(
                "progress",
                {"step": step, "total": total, "percent": int(step / max(total, 1) * 100), "message": message},
            )
        )

    async def runner() -> None:
        try:
            result = await detonate_lab_scenario(scenario_id, progress_callback=on_progress)
            await queue.put(_sse_pack("result", result.model_dump()))
        except ValueError as exc:
            await queue.put(_sse_pack("scan_error", {"error_code": "NOT_FOUND", "message": str(exc)}))
        except Exception as exc:
            await queue.put(_sse_pack("scan_error", {"error_code": "INTERNAL_ERROR", "message": str(exc)}))
        finally:
            await queue.put(None)

    async def event_generator():
        task = asyncio.create_task(runner())
        try:
            while True:
                item = await queue.get()
                if item is None:
                    break
                yield item
        finally:
            if not task.done():
                task.cancel()

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.get("/api/scans/{scan_id}", response_model=ScanResult, tags=["Scanner"])
async def read_scan(scan_id: str) -> ScanResult:
    data = get_scan_by_id(scan_id)
    if not data:
        raise HTTPException(status_code=404, detail="Không tìm thấy báo cáo quét này.")
    return ScanResult(**data)


@app.get("/api/history", response_model=list[ScanHistoryItem], tags=["Scanner"])
async def list_history(limit: int = Query(default=15, ge=1, le=50)) -> list[ScanHistoryItem]:
    rows = get_recent_scans(limit=limit)
    return [ScanHistoryItem(**r) for r in rows]


@app.get("/api/feeds/status", response_model=FeedStatusResponse, tags=["Threat Intelligence"])
async def read_feeds_status() -> FeedStatusResponse:
    return get_feeds_status()


@app.post("/api/feeds/sync", response_model=FeedStatusResponse, tags=["Threat Intelligence"])
async def trigger_feeds_sync() -> FeedStatusResponse:
    return await sync_remote_feeds()


# ======================== CẤP 7: QR AN TOÀN & PHÂN TÍCH TIN NHẮN / ẢNH ========================


@app.post("/api/scan/qr", response_model=QrScanResult, tags=["Level 7 - Safe QR & Scam Shield"])
async def scan_qr_endpoint(
    file: UploadFile | None = File(default=None),
    raw_payload: str = Form(default="", max_length=4096),
    deep_scan: bool = Form(default=False),
) -> QrScanResult:
    """Quét ảnh mã QR (hỗ trợ nhiều QR / phát hiện dán đè Cấp 35) hoặc chuỗi VietQR EMVCo trực tiếp."""
    metrics.inc("qr_scans_total")
    if file is not None:
        raw = await file.read(MAX_UPLOAD_BYTES + 1)
        if len(raw) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="Ảnh mã QR vượt quá giới hạn 6 MB.")
        return await scan_qr_image_bytes(raw, deep_scan=deep_scan)
    if raw_payload.strip():
        return await analyze_qr_payload(raw_payload.strip(), deep_scan=deep_scan)
    raise HTTPException(status_code=400, detail="Vui lòng tải ảnh mã QR hoặc cung cấp nội dung QR.")


@app.post("/api/scan/qr/demo-overlay", response_model=QrScanResult, tags=["Level 35 - VietQR EMVCo & Multi-QR Overlay"])
async def scan_qr_demo_overlay_endpoint() -> QrScanResult:
    """Chạy mô phỏng 1 bấm phát hiện ảnh có 2 mã QR dán đè (1 VietQR thật + 1 QR lừa đảo giả Vietcombank)."""
    metrics.inc("qr_scans_total")
    img_bytes = build_demo_multi_qr_overlay_image()
    return await scan_qr_image_bytes(img_bytes, deep_scan=False)


@app.post("/api/ocr/extract", response_model=OcrExtractResult, tags=["Level 34 - Vietnamese OCR & Entity Extraction"])
async def ocr_extract_endpoint(
    text: str = Form(default=""),
    file: UploadFile | None = File(default=None),
) -> OcrExtractResult:
    """Cấp 34 — OCR tiếng Việt có dấu, tách mọi link (kể cả link vỡ dòng/che chấm) & SĐT từ ảnh chụp tin nhắn."""
    img_bytes: bytes | None = None
    mime = "image/png"
    if file is not None:
        img_bytes = await file.read(MAX_UPLOAD_BYTES + 1)
        if len(img_bytes) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="Ảnh chụp vượt quá giới hạn 6 MB.")
        mime = file.content_type or "image/png"
    if not text.strip() and not img_bytes:
        raise HTTPException(status_code=400, detail="Vui lòng tải ảnh chụp màn hình hoặc nhập văn bản.")
    return await extract_ocr_links_and_phones(image_bytes=img_bytes, image_mime=mime, extra_text=text)


@app.post("/api/analyze/scam", response_model=ScamAnalysisResult, tags=["Level 7 - Safe QR & Scam Shield"])
async def analyze_scam_text_endpoint(payload: ScamAnalyzeRequest) -> ScamAnalysisResult:
    """Phân tích tin nhắn Zalo/SMS/Facebook phát hiện 12 kịch bản thao túng tâm lý VN & tách link tự động."""
    metrics.inc("scam_analyses_total")
    if not payload.text.strip():
        raise HTTPException(status_code=400, detail="Vui lòng nhập nội dung tin nhắn cần kiểm tra.")
    return await analyze_scam_message_or_image(text=payload.text)


@app.post("/api/analyze/scam/upload", response_model=ScamAnalysisResult, tags=["Level 7 - Safe QR & Scam Shield"])
async def analyze_scam_upload_endpoint(
    text: str = Form(default=""),
    file: UploadFile | None = File(default=None),
) -> ScamAnalysisResult:
    """Phân tích ảnh chụp màn hình tin nhắn lừa đảo (kèm tự quét QR ẩn & Gemini Multimodal OCR nếu gắn key)."""
    metrics.inc("scam_analyses_total")
    img_bytes: bytes | None = None
    mime = "image/png"
    if file is not None:
        img_bytes = await file.read(MAX_UPLOAD_BYTES + 1)
        if len(img_bytes) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="Ảnh chụp màn hình vượt quá giới hạn 6 MB.")
        mime = file.content_type or "image/png"
    if not text.strip() and not img_bytes:
        raise HTTPException(status_code=400, detail="Vui lòng dán tin nhắn hoặc tải ảnh chụp màn hình.")
    return await analyze_scam_message_or_image(text=text, image_bytes=img_bytes, image_mime=mime)


# ======================== CẤP 28–29: KIỂM TRA TĨNH TỆP .APK / .PDF / .DOCX / .ZIP ========================


@app.post("/api/file/audit", response_model=FileAuditResult, tags=["Level 28-29 - Static File Auditor"])
async def audit_uploaded_file_endpoint(
    file: UploadFile = File(...),
) -> FileAuditResult:
    """
    Kiểm tra tĩnh 100% trong bộ nhớ (<= 12 MB, không thực thi, không ghi ra đĩa) tệp .apk, .pdf, .docx, .xlsx, .zip
    phát hiện quyền gián điệp Android (Accessibility + SMS), PDF JavaScript, Macro VBA, đuôi giả .pdf.exe và ZIP Bomb!
    """
    metrics.inc("file_audits_total")
    raw = await file.read(MAX_FILE_AUDIT_BYTES + 1)
    if not raw:
        raise HTTPException(status_code=400, detail="Tệp tải lên rỗng.")
    if len(raw) > MAX_FILE_AUDIT_BYTES:
        raise HTTPException(status_code=413, detail="Tệp vượt quá giới hạn an toàn 12 MB.")
    try:
        return audit_uploaded_file_bytes(file.filename or "uploaded.bin", raw)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/file/audit-demo/{sample_id}", response_model=FileAuditResult, tags=["Level 28-29 - Static File Auditor"])
async def audit_demo_file_endpoint(sample_id: str) -> FileAuditResult:
    """Chạy kiểm thử tức thì trên 4 tệp mẫu mô phỏng 100% vô hại (fake_vneid_apk, malicious_pdf_js, macro_docx, clean_pdf)."""
    metrics.inc("file_audits_total")
    try:
        fname, raw = build_demo_sample_file(sample_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return audit_uploaded_file_bytes(fname, raw)


# ======================== CẤP 8: CỘNG ĐỒNG HIỆP SĨ & PHÒNG TẬP PHẢN XẠ ========================


@app.post("/api/community/report", response_model=CommunityReportResponse, tags=["Level 8 - Community & Education"])
async def create_community_report(payload: CommunityReportRequest) -> CommunityReportResponse:
    """Gửi báo cáo link lừa đảo với cơ chế AI kiểm duyệt tự động chống báo cáo oan vào trang sạch."""
    try:
        return submit_community_report(
            raw_url=payload.url,
            category=payload.category,
            reporter_alias=payload.reporter_alias,
            note=payload.note,
        )
    except UnsafeTargetError as exc:
        metrics.inc("ssrf_blocked_total")
        raise HTTPException(status_code=400, detail={"error_code": "SSRF_BLOCKED", "message": str(exc)}) from exc
    except InvalidUrlError as exc:
        raise HTTPException(status_code=400, detail={"error_code": "INVALID_URL", "message": str(exc)}) from exc


@app.get("/api/community/radar", response_model=CommunityRadarResponse, tags=["Level 8 - Community & Education"])
async def read_community_radar(limit: int = Query(default=12, ge=1, le=50)) -> CommunityRadarResponse:
    """Bản đồ Radar Xu hướng Lừa đảo Cộng đồng (chỉ hiển thị báo cáo đã qua AI xác minh & Defanged)."""
    return get_scam_radar(limit=limit)


@app.get("/api/simulator/questions", tags=["Level 8 - Community & Education"])
async def read_simulator_questions() -> list[dict]:
    """Lấy 18 tình huống thực chiến của Phòng tập Phản xạ An toàn số."""
    return get_simulator_questions_public()


@app.post("/api/simulator/submit", tags=["Level 8 - Community & Education"])
async def submit_simulator_quiz(payload: SimulatorSubmitRequest) -> dict:
    """Chấm điểm Phòng tập Phản xạ An toàn số, giải thích chi tiết từng tình huống & cấp huy hiệu."""
    return evaluate_simulator_submission(
        player_name=payload.player_name,
        school_or_class=payload.school_or_class,
        answers=payload.answers,
        mode=payload.mode,
    )


@app.get("/api/simulator/leaderboard", tags=["Level 8 - Community & Education"])
async def read_simulator_leaderboard(limit: int = Query(default=15, ge=1, le=50)) -> list[dict]:
    return get_simulator_leaderboard(limit=limit)


# ======================== CẤP 9: KHẢO SÁT THỰC NGHIỆM XÃ HỘI ========================


@app.post("/api/survey/submit", tags=["Level 9 & 38 - User Study Survey"])
async def submit_user_study_survey(payload: SurveySubmitRequest) -> dict:
    """Ghi nhận ẩn danh 1 phiếu Khảo sát Thực nghiệm Xã hội (có đồng thuận, Pre/Post-test + SUS 10 câu)."""
    try:
        return submit_survey_response(
            participant_group=payload.participant_group,
            pre_test_score=payload.pre_test_score,
            post_test_score=payload.post_test_score,
            sus_answers=payload.sus_answers,
            xai_clarity_rating=payload.xai_clarity_rating,
            feedback_note=payload.feedback_note,
            consent_agreed=payload.consent_agreed,
            survey_round=payload.survey_round,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/survey/stats", tags=["Level 9 & 38 - User Study Survey"])
async def read_user_study_stats() -> dict:
    """Thống kê trực tiếp Khảo sát Xã hội kèm kiểm định Paired t-test, Wilcoxon & điểm SUS."""
    return get_survey_statistics()


@app.get("/api/survey/export-csv", tags=["Level 38 - User Study Round 1"])
async def export_user_study_csv() -> PlainTextResponse:
    """Cấp 38: Xuất dữ liệu khảo sát ẩn danh 100% (UTF-8 BOM, 0 PII) định dạng CSV cho kiểm định SciPy/SPSS."""
    csv_text = export_survey_csv()
    return PlainTextResponse(
        content=csv_text,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="lachanso_survey_anonymous.csv"'},
    )


# ======================== CẤP 36–40: GIAI ĐOẠN IV-B (ẢNH THAM KHẢO, FEEDBACK H1, A/B H2, BẢN TIN) ========================


@app.post("/api/image/inspect-signals", tags=["Level 36 - Image Metadata Signals (Reference Only)"])
async def inspect_image_signals_endpoint(
    file: UploadFile = File(...),
    doc_type: str = Form(default="bill_chuyen_khoan"),
) -> dict:
    """Cấp 36: Soi dấu hiệu siêu dữ liệu ảnh chỉnh sửa (EXIF/PNG) — CHỈ MANG TÍNH THAM KHẢO, tuyệt đối không kết luận thật/giả."""
    raw = await file.read(MAX_UPLOAD_BYTES + 1)
    if not raw:
        raise HTTPException(status_code=400, detail="Ảnh tải lên rỗng.")
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Ảnh vượt quá giới hạn an toàn 6 MB.")
    try:
        return inspect_image_editing_signals(raw, doc_type=doc_type)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/feedback", tags=["Level 37 - Scan Feedback Loop (H1)"])
async def submit_scan_feedback_endpoint(payload: ScanFeedbackRequest) -> dict:
    """Cấp 37: Ghi nhận phản hồi 👍 Đúng / 👎 Chưa chính xác sau mỗi lượt quét để đo độ chính xác thực tế (H1)."""
    try:
        return submit_scan_feedback(
            scan_id=payload.scan_id,
            is_accurate=payload.is_accurate,
            predicted_verdict=payload.predicted_verdict,
            reported_expected_verdict=payload.reported_expected_verdict,
            note=payload.note,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/feedback/stats", tags=["Level 37 - Scan Feedback Loop (H1)"])
async def read_scan_feedback_stats() -> dict:
    """Cấp 37: Thống kê độ chính xác thực tế (H1) và tiến độ thu thập ≥ 300 phản hồi từ người dùng."""
    return get_feedback_stats()


@app.get("/api/ab/scenarios", tags=["Level 39 - A/B XAI Experiment (H2)"])
async def read_ab_experiment_scenarios(
    variant: Literal["A_score_only", "B_xai_vi"] = Query(default="B_xai_vi"),
) -> dict:
    """Cấp 39: Lấy 6 tình huống đối chứng A/B (Nhóm A chỉ xem điểm số vs Nhóm B xem Giải thích XAI Tiếng Việt)."""
    return get_ab_scenarios_public(variant=variant)


@app.post("/api/ab/submit", tags=["Level 39 - A/B XAI Experiment (H2)"])
async def submit_ab_experiment_endpoint(payload: AbTrialSubmitRequest) -> dict:
    """Cấp 39: Ghi nhận kết quả 1 lượt thí nghiệm A/B kiểm chứng giả thuyết H2."""
    return submit_ab_experiment_trial(
        variant=payload.variant,
        participant_group=payload.participant_group,
        answers=payload.answers,
        avg_decision_seconds=payload.avg_decision_seconds,
        confidence_rating=payload.confidence_rating,
    )


@app.get("/api/ab/stats", tags=["Level 39 - A/B XAI Experiment (H2)"])
async def read_ab_experiment_stats() -> dict:
    """Cấp 39: Thống kê so sánh Nhóm B (XAI) vs Nhóm A (Chỉ điểm số) kèm Welch t-test, Mann-Whitney U & Cohen's d."""
    return get_ab_experiment_statistics()


@app.get("/api/bulletins", tags=["Level 40 - Official Security Bulletins"])
async def read_official_bulletins_endpoint(
    category: str = Query(default="", max_length=40),
    limit: int = Query(default=20, ge=1, le=50),
) -> dict:
    """Cấp 40: Bản tin cảnh báo thủ đoạn lừa đảo chính thống có dẫn nguồn (.gov.vn / Bộ Công an / Cục ATTT / NHNN)."""
    return get_official_bulletins(category=category, limit=limit)


# ======================== CẤP 41–50: GIAI ĐOẠN V (LINK ẨN, .EML, GHI ÂM, 25 KỊCH BẢN, TUYỂN DỤNG, Q&A) ========================


@app.post("/api/analyze/links-batch", tags=["Level 41 - Message Link & Anchor Mismatch Auditor"])
async def analyze_links_batch_endpoint(payload: LinkBatchAuditRequest) -> dict:
    """Cấp 41: Tách mọi liên kết từ tin nhắn/HTML/Markdown, bắt chữ hiển thị khác link thật, lột link bọc FB/YouTube/Google & quét đồng loạt."""
    return audit_links_in_message(payload.content)


@app.post("/api/email/audit-eml", tags=["Level 42 - Email .eml Security Auditor"])
async def audit_eml_upload_endpoint(file: UploadFile = File(...)) -> dict:
    """Cấp 42: Soi tĩnh tệp email gốc `.eml` (< 2s, 100% trong RAM): giả người gửi, SPF/DKIM/DMARC, link ẩn & tệp đính kèm."""
    raw = await file.read(MAX_EML_BYTES + 1)
    if not raw:
        raise HTTPException(status_code=400, detail="Tệp .eml tải lên rỗng.")
    if len(raw) > MAX_EML_BYTES:
        raise HTTPException(status_code=413, detail="Tệp .eml vượt quá giới hạn an toàn 12 MB.")
    try:
        return audit_eml_bytes(raw, filename=file.filename or "message.eml")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/email/audit-demo/{sample_id}", tags=["Level 42 - Email .eml Security Auditor"])
async def audit_eml_demo_endpoint(sample_id: str) -> dict:
    """Cấp 42: Chạy kiểm thử tức thì trên 3 mẫu .eml vô hại (fake_bank_eml, fake_tax_attachment_eml, clean_school_eml)."""
    try:
        fname, raw = build_demo_eml_sample(sample_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return audit_eml_bytes(raw, filename=fname)


@app.get("/api/call/demos", tags=["Level 43 - Call Audio & Transcript Scam Auditor"])
async def list_call_demo_scripts() -> dict:
    """Cấp 43: Danh sách 3 kịch bản cuộc gọi mẫu mô phỏng (Giả Công an, Giả Điện lực EVN, Đối chứng sạch)."""
    return {"demos": CALL_DEMO_SCRIPTS}


@app.post("/api/call/analyze", tags=["Level 43 - Call Audio & Transcript Scam Auditor"])
async def analyze_call_upload_endpoint(
    transcript: str = Form(default=""),
    file: UploadFile | None = File(default=None),
) -> dict:
    """Cấp 43: Phân tích tệp ghi âm cuộc gọi (.mp3/.wav/.m4a/.ogg ≤ 10 MB) hoặc lời thoại phát hiện 8 kịch bản gọi lừa đảo VN."""
    audio_bytes: bytes | None = None
    audio_mime = "audio/mpeg"
    if file is not None:
        audio_bytes = await file.read(MAX_CALL_AUDIO_BYTES + 1)
        if len(audio_bytes) > MAX_CALL_AUDIO_BYTES:
            raise HTTPException(status_code=413, detail="Tệp ghi âm vượt quá giới hạn an toàn 10 MB.")
        audio_mime = file.content_type or "audio/mpeg"
    if not transcript.strip() and not audio_bytes:
        raise HTTPException(status_code=400, detail="Vui lòng tải tệp ghi âm hoặc dán lời thoại cuộc gọi.")
    try:
        return await analyze_call_audio_or_transcript(
            transcript=transcript,
            audio_bytes=audio_bytes,
            audio_mime=audio_mime,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/call/analyze-text", tags=["Level 43 - Call Audio & Transcript Scam Auditor"])
async def analyze_call_text_endpoint(payload: CallTextAnalyzeRequest) -> dict:
    """Cấp 43: Phân tích nhanh lời thoại cuộc gọi tiếng Việt qua JSON."""
    return await analyze_call_audio_or_transcript(transcript=payload.transcript)


@app.post("/api/analyze/job-scam", tags=["Level 45 - Job Scam Auditor"])
async def analyze_job_scam_endpoint(payload: JobScamRequest) -> dict:
    """Cấp 45: Kiểm tra tin tuyển dụng 'Việc nhẹ lương cao' (đòi cọc, Telegram nhiệm vụ, lương phi lý, thiếu MST)."""
    try:
        return audit_job_posting(payload.text)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/assistant/ask", tags=["Level 48 - Grounded Cybersecurity Q&A Assistant"])
async def ask_safety_assistant_endpoint(payload: SafetyQaRequest) -> dict:
    """Cấp 48: Trợ lý Hỏi-Đáp An toàn Mạng tiếng Việt ngắn gọn — 100% câu trả lời có dẫn nguồn cơ quan chính thống."""
    try:
        return await ask_safety_assistant(payload.question)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


# ======================== CẤP 51–60: ỨNG CỨU KHẨN CẤP 30S, 42 TỔNG ĐÀI, GIA ĐÌNH & PWA NGOẠI TUYẾN ========================


@app.post("/api/emergency/triage", tags=["Level 51-54 - Emergency Rescue Center"])
async def emergency_triage_endpoint(payload: EmergencyTriageRequest) -> dict:
    """Cấp 51: Phân loại sự cố từ 3 câu hỏi → Checklist ứng cứu tài khoản từng phút (< 30 giây)."""
    return triage_emergency(
        incident_type=payload.incident_type,
        shared_sensitive=payload.shared_sensitive,
        bank_query=payload.bank_query,
    )


@app.get("/api/emergency/hotlines", tags=["Level 51-54 - Emergency Rescue Center"])
async def read_bank_hotlines_endpoint(
    q: str = Query(default="", max_length=80),
    type: str = Query(default="", max_length=20),
) -> dict:
    """Cấp 52: Danh bạ 1 chạm 42 tổng đài khóa thẻ Ngân hàng, Ví điện tử & Công an (100% có nguồn chính thức)."""
    return list_bank_hotlines(q=q, item_type=type)


@app.get("/api/emergency/android-guide", tags=["Level 51-54 - Emergency Rescue Center"])
async def read_android_spyware_guide_endpoint() -> dict:
    """Cấp 53: Hướng dẫn trực quan 6 bước tắt quyền Trợ năng (Accessibility) & gỡ App gián điệp Android."""
    return get_android_spyware_removal_guide()


@app.get("/api/emergency/family-passphrase", tags=["Level 51-54 - Emergency Rescue Center"])
async def read_family_passphrase_endpoint(family_name: str = Query(default="Gia đình mình", max_length=60)) -> dict:
    """Cấp 54: Sinh bộ 'Mật khẩu Gia đình' chống lừa đảo Deepfake Video/Giọng nói (1 trang in được)."""
    return generate_family_passphrase_card(family_name=family_name)


@app.post("/api/family/pair", tags=["Level 55 - Family Telegram Protection"])
async def create_family_pair_endpoint(payload: FamilyPairRequest) -> dict:
    """Cấp 55: Tạo mã ghép cặp Bảo vệ Gia đình 6 ký tự (chờ thiết bị ông bà xác nhận đồng ý)."""
    try:
        return create_family_pairing(
            guardian_name=payload.guardian_name,
            telegram_chat_id=payload.telegram_chat_id,
            senior_label=payload.senior_label,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/family/confirm", tags=["Level 55 - Family Telegram Protection"])
async def confirm_family_pair_endpoint(payload: FamilyConfirmRequest) -> dict:
    """Cấp 55: Xác nhận đồng thuận từ thiết bị người được bảo vệ."""
    try:
        return confirm_family_pairing(pair_code=payload.pair_code, consent_agreed=payload.consent_agreed)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/family/links", tags=["Level 55 - Family Telegram Protection"])
async def read_family_links_endpoint() -> list[dict]:
    """Cấp 55: Liệt kê danh sách liên kết gia đình đã tạo (không lộ Chat ID riêng tư)."""
    return list_family_pairings()


@app.post("/api/family/alert", tags=["Level 55 - Family Telegram Protection"])
async def dispatch_family_alert_endpoint(payload: FamilyAlertDispatchRequest) -> dict:
    """Cấp 55: Gửi tức thì cảnh báo link Đỏ tới người thân đã đồng thuận (< 5 giây)."""
    try:
        return await dispatch_family_red_alert(
            pair_code=payload.pair_code,
            defanged_url=payload.defanged_url,
            risk_score=payload.risk_score,
            verdict_label=payload.verdict_label,
            summary_vi=payload.summary_vi,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/share-target", tags=["Level 59 - PWA Web Share Target"])
async def pwa_share_target_endpoint(
    url: str = Query(default="", max_length=2048),
    text: str = Query(default="", max_length=4096),
    title: str = Query(default="", max_length=300),
):
    """Cấp 59: Cổng nhận chia sẻ 2 chạm từ Zalo/SMS/Chrome trên Android (PWA Web Share Target)."""
    from urllib.parse import quote

    candidate = url.strip()
    if not candidate and text:
        m = re.search(r"https?://[^\s<>'\"]+", text, re.IGNORECASE)
        if m:
            candidate = m.group(0).strip()
    if candidate:
        return RedirectResponse(url=f"/?scan={quote(candidate, safe='')}", status_code=302)
    merged = f"{title} {text}".strip()
    if merged:
        return RedirectResponse(url=f"/?shared_text={quote(merged[:1200], safe='')}", status_code=302)
    return RedirectResponse(url="/", status_code=302)


@app.get("/api/offline-pack", tags=["Level 60 - Offline Emergency Pack"])
async def read_offline_emergency_pack() -> dict:
    """Cấp 60: Gói dữ liệu Khẩn cấp Ngoại tuyến (42 tổng đài, hướng dẫn gỡ APK Android & 244 thương hiệu chính chủ) cho chế độ máy bay."""
    hotlines = list_bank_hotlines()
    android_guide = get_android_spyware_removal_guide()
    brands = [
        {
            "name": b.name,
            "category": b.category,
            "domains": list(b.official_domains[:2]),
            "hotline": b.official_hotline,
        }
        for b in load_brands_registry()
    ]
    return {
        "pack_version": "1.8.0-offline",
        "hotlines_total": hotlines["total"],
        "hotlines": hotlines["hotlines"],
        "android_guide": android_guide,
        "brands_total": len(brands),
        "brands": brands,
    }


# ======================== CẤP 61–70: TELEGRAM BOT, EXTENSION v2 ZIP, BATCH 200 URL & WATCHLIST ========================


@app.post("/api/telegram/webhook", tags=["Level 61 - Telegram Bot Webhook (0đ)"])
async def telegram_bot_webhook_endpoint(
    request: Request,
    x_telegram_secret: str | None = Header(default=None, alias="X-Telegram-Bot-Api-Secret-Token"),
) -> dict:
    """Cấp 61: Webhook Bot Telegram 0đ chạy ngay trên FastAPI — quét link, tin nhắn 25 kịch bản & tra tổng đài < 5 giây."""
    expected_secret = (settings.telegram_webhook_secret or "").strip()
    if expected_secret and x_telegram_secret != expected_secret:
        raise HTTPException(status_code=403, detail="Mã xác thực Webhook Telegram không hợp lệ.")
    try:
        update = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Payload JSON Webhook không hợp lệ.") from exc
    return await handle_telegram_update(update)


@app.get("/api/extension/download-zip", tags=["Level 62-65 - Browser Extension v2 (0đ)"])
async def download_extension_v2_zip() -> Response:
    """Cấp 65: Đóng gói trực tiếp thư mục `extension/` (Chrome/Edge/Cốc Cốc + manifest.firefox.json) thành file .zip 0đ trong RAM."""
    ext_dir = settings.repo_root / "extension"
    if not ext_dir.exists():
        raise HTTPException(status_code=404, detail="Không tìm thấy thư mục extension/.")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(ext_dir.rglob("*")):
            if p.is_file() and "__pycache__" not in p.parts:
                zf.write(p, arcname=f"la-chan-so-extension-v2/{p.relative_to(ext_dir).as_posix()}")
    return Response(
        content=buf.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": 'attachment; filename="la-chan-so-extension-v2.zip"'},
    )


def _run_batch_urls(urls: list[str]) -> dict:
    t0 = time.perf_counter()
    results: list[dict] = []
    danger_cnt = susp_cnt = safe_cnt = err_cnt = 0
    for idx, raw in enumerate(urls[:200], start=1):
        u = (raw or "").strip()
        if not u:
            continue
        try:
            q = run_quick_check(u, compute_shap=False)
            v = q["verdict"]
            if v == "dangerous":
                danger_cnt += 1
            elif v == "suspicious":
                susp_cnt += 1
            else:
                safe_cnt += 1
            results.append(
                {
                    "index": idx,
                    "defanged_url": q["defanged_url"],
                    "registered_domain": q["registered_domain"],
                    "risk_score": q["risk_score"],
                    "verdict": v,
                    "verdict_label": q["verdict_label"],
                    "reason_vi": q["reason_vi"],
                }
            )
        except (UnsafeTargetError, InvalidUrlError) as exc:
            err_cnt += 1
            results.append(
                {
                    "index": idx,
                    "defanged_url": defang_url(u),
                    "registered_domain": "",
                    "risk_score": 85 if isinstance(exc, UnsafeTargetError) else 0,
                    "verdict": "dangerous" if isinstance(exc, UnsafeTargetError) else "error",
                    "verdict_label": "Bị chặn an toàn (SSRF)" if isinstance(exc, UnsafeTargetError) else "URL không hợp lệ",
                    "reason_vi": str(exc),
                }
            )
    duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "total_processed": len(results),
        "dangerous_count": danger_cnt,
        "suspicious_count": susp_cnt,
        "safe_count": safe_cnt,
        "error_count": err_cnt,
        "duration_ms": duration_ms,
        "within_30s_kpi": duration_ms < 30000.0,
        "results": results,
    }


@app.post("/api/scan/batch", tags=["Level 66 - Batch 200 URL Scanner"])
async def batch_scan_urls_endpoint(payload: BatchScanRequest) -> dict:
    """Cấp 66: Quét hàng loạt tối đa 200 URL (< 30 giây KPI) phục vụ nhà trường, tổ chức & nghiên cứu."""
    return await asyncio.to_thread(_run_batch_urls, payload.urls)


@app.post("/api/scan/batch/export-csv", tags=["Level 66 - Batch 200 URL Scanner"])
async def batch_scan_export_csv_endpoint(payload: BatchScanRequest) -> PlainTextResponse:
    """Cấp 66: Quét hàng loạt tối đa 200 URL và xuất thẳng bảng CSV chuẩn Excel (UTF-8 BOM)."""
    batch = await asyncio.to_thread(_run_batch_urls, payload.urls)
    buf = io.StringIO()
    buf.write("\ufeff")
    w = csv.writer(buf)
    w.writerow(["STT", "URL_Da_Vo_Hieu_Hoa", "Ten_Mien_Goc", "Diem_Rui_Ro", "Ket_Luan", "Ly_Do"])
    for r in batch["results"]:
        w.writerow([r["index"], r["defanged_url"], r["registered_domain"], r["risk_score"], r["verdict_label"], r["reason_vi"]])
    return PlainTextResponse(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="lachanso_batch_scan.csv"'},
    )


@app.post("/api/watchlist", tags=["Level 67 - School & Shop Domain Watchlist"])
async def add_watchlist_endpoint(payload: WatchlistCreateRequest) -> dict:
    """Cấp 67: Thêm tên miền Trường học hoặc Shop vào Watchlist nối trực tiếp Radar CT Logs (Cấp 11)."""
    try:
        return add_watchlist_domain(
            domain=payload.domain,
            org_name=payload.org_name,
            contact_channel=payload.contact_channel,
        )
    except (ValueError, InvalidUrlError, UnsafeTargetError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/watchlist", tags=["Level 67 - School & Shop Domain Watchlist"])
async def list_watchlist_endpoint() -> list[dict]:
    """Cấp 67: Liệt kê các tên miền Trường học & Shop đang được bảo vệ bởi Watchlist CT Logs."""
    return list_watchlist_domains()


# ======================== CẤP 71–80: PHÁP Y SỐ SHA-256, TAKEDOWN, SURGE 24H, KHIẾU NẠI FP & MINH BẠCH ========================


@app.get("/api/scans/{scan_id}/evidence-pack", tags=["Level 71 - Forensic Evidence SHA-256"])
async def read_scan_evidence_pack(scan_id: str) -> dict:
    """Cấp 71: Xuất Biên bản Bằng chứng Pháp y Số có mã băm niêm phong SHA-256 (< 2 giây)."""
    data = get_scan_by_id(scan_id)
    if not data:
        raise HTTPException(status_code=404, detail="Không tìm thấy lượt quét này để xuất biên bản.")
    return build_forensic_evidence_pack(data)


@app.get("/api/scans/{scan_id}/takedown-draft", tags=["Level 72 - Abuse Takedown Draft"])
async def read_scan_takedown_draft(scan_id: str) -> dict:
    """Cấp 72: Soạn sẵn đơn báo cáo gỡ trang lừa đảo song ngữ Việt–Anh kèm đầu mối abuse (< 10 giây)."""
    data = get_scan_by_id(scan_id)
    if not data:
        raise HTTPException(status_code=404, detail="Không tìm thấy lượt quét này để soạn đơn gỡ trang.")
    return build_takedown_draft(data)


@app.get("/api/radar/surge-24h", tags=["Level 73 - 24h Scam Surge Detector"])
async def read_scam_surge_24h() -> dict:
    """Cấp 73: Phát hiện sóng lừa đảo bùng phát trong 24 giờ gần nhất theo Z-score từng thương hiệu."""
    return compute_scam_surge_24h()


@app.get("/api/community/reputation", tags=["Level 74 - Reporter Reputation & Anti-Poisoning"])
async def read_community_reputation(limit: int = Query(default=15, ge=1, le=50)) -> list[dict]:
    """Cấp 74: Bảng điểm uy tín cộng đồng & trạng thái phát hiện tài khoản cố tình báo cáo oan."""
    return list_community_reputation_board(limit=limit)


@app.post("/api/disputes/submit", tags=["Level 75 - False-Positive Dispute Portal"])
async def submit_fp_dispute_endpoint(payload: FpDisputeRequest) -> dict:
    """Cấp 75: Cổng Khiếu nại Báo nhầm cho Chủ Website — tự động tái kiểm ngay lập tức & cam kết SLA < 24 giờ."""
    try:
        return submit_fp_dispute(
            url=payload.url,
            owner_org=payload.owner_org,
            contact_email=payload.contact_email,
            reason_vi=payload.reason_vi,
        )
    except (InvalidUrlError, UnsafeTargetError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/disputes", tags=["Level 75 - False-Positive Dispute Portal"])
async def list_fp_disputes_endpoint(limit: int = Query(default=20, ge=1, le=100)) -> list[dict]:
    """Cấp 75: Liệt kê các yêu cầu khiếu nại báo nhầm và trạng thái tái kiểm minh bạch."""
    return list_fp_disputes(limit=limit)


@app.get("/api/transparency/stats", tags=["Level 78 - Impact Transparency Dashboard"])
async def read_impact_transparency() -> dict:
    """Cấp 78: Bảng Minh bạch Tác động tự cập nhật (số link chặn, chiêu phổ biến, độ chính xác H1)."""
    return get_impact_transparency_stats()


@app.get("/privacy", include_in_schema=False)
async def serve_privacy_transparency_center():
    """Cấp 94: Trung tâm Minh bạch & Quyền riêng tư công khai."""
    return FileResponse(str(settings.static_dir / "privacy.html"))


@app.get("/api/demo/poster-qr.png", tags=["Level 96 - Presentation Mode Kit"])
async def generate_poster_qr_png(
    target_url: str = Query(default="https://la-chan-so.onrender.com/", max_length=240),
) -> Response:
    """Cấp 96: Sinh ảnh mã QR PNG sắc nét đặt lên Poster ViSEF dẫn thẳng tới Lá Chắn Số v2.0."""
    import qrcode

    safe_url = target_url.strip() if target_url.strip().startswith(("https://", "http://")) else "https://la-chan-so.onrender.com/"
    img = qrcode.make(safe_url, box_size=8, border=3)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return Response(
        content=buf.getvalue(),
        media_type="image/png",
        headers={"Cache-Control": "public, max-age=86400"},
    )


@app.get("/api/demo/presentation-kit", tags=["Level 96 - Presentation Mode Kit"])
async def read_presentation_mode_kit() -> dict:
    """Cấp 96: Chế độ Trình diễn Hội trường Thi (QR Poster, 20 kịch bản Lab ngoại tuyến, kiểm tra chuyển AI_TIER=paid)."""
    from testbed.scenarios import list_scenarios

    scenarios = list_scenarios()
    return {
        "release": "Lá Chắn Số v2.0 (100/100 Cấp)",
        "live_url": "https://la-chan-so.onrender.com/",
        "judge_portal_url": "https://la-chan-so.onrender.com/?mode=judge",
        "privacy_url": "https://la-chan-so.onrender.com/privacy",
        "poster_qr_endpoint": "/api/demo/poster-qr.png",
        "current_ai_tier": settings.ai_tier,
        "gemini_configured": bool(settings.gemini_api_key.strip()),
        "offline_lab_scenarios_count": len(scenarios),
        "offline_demo_ready": len(scenarios) >= 20 and is_ml_model_ready(),
        "competition_day_checklist_vi": [
            "1. In mã QR từ /api/demo/poster-qr.png dán góc phải Poster ViSEF.",
            "2. Giữ ấm server bằng /api/ping (cron-job.org 10 phút/lần).",
            "3. Trong ngày thi chính thức có thể đổi biến AI_TIER=paid trên Render để dùng Gemini 4 Carbon & Neon; sau thi đổi lại AI_TIER=free (0đ).",
            "4. Nếu hội trường mất Wi-Fi: chạy cục bộ và trình diễn toàn bộ 20 kịch bản Phòng Lab cô lập + Gói Khẩn cấp Ngoại tuyến (Cấp 60)!",
        ],
    }


@app.get("/api/db/backup-summary", tags=["Level 99 - Database Backup & Restore"])
async def read_db_backup_summary() -> dict:
    """Cấp 99: Tổng quan sẵn sàng Sao lưu & Khôi phục 11 bảng dữ liệu bền vững (< 5 phút KPI)."""
    st = get_db_persistence_status()
    rpt_path = settings.repo_root / "ml" / "reports" / "backup_restore_level99.json"
    return {
        "persistent_tables_count": len(st["persistent_tables"]),
        "persistent_tables": st["persistent_tables"],
        "local_counts": st["local_counts"],
        "turso_connected": st["connected"],
        "restore_self_test": json.loads(rpt_path.read_text(encoding="utf-8")) if rpt_path.exists() else None,
        "cli_command": "api\\.venv\\Scripts\\python.exe api/scripts/backup_restore_db.py --export backup_v20.json",
    }


@app.get("/api/guides/playbooks", tags=["Level 79 - Audience Quick Playbooks"])
async def read_audience_playbooks() -> dict:
    """Cấp 79: Cẩm nang nhanh 5 nguyên tắc vàng theo 3 nhóm đối tượng (Học sinh, Phụ huynh, Người bán hàng)."""
    return get_audience_playbooks()


# ======================== CẤP 10: OPEN API v1, API KEYS & DEMO DỰ PHÒNG ========================


@app.post("/api/v1/keys/issue", tags=["Level 10 - Open API & School Widget"])
async def issue_open_api_key(payload: ApiKeyIssueRequest) -> dict:
    """Cấp khóa Open API miễn phí cho Website trường học / CLB STEM (chỉ lưu hash SHA-256 trong DB)."""
    return issue_api_key(owner_name=payload.owner_name, organization=payload.organization)


@app.get("/api/v1/keys", tags=["Level 10 - Open API & School Widget"])
async def list_open_api_keys() -> list[dict]:
    """Liệt kê danh sách metadata khóa Open API đã cấp (không bao giờ lộ khóa gốc)."""
    return list_api_keys_meta()


@app.post("/api/v1/quick-check", tags=["Level 10 - Open API & School Widget"])
async def open_api_quick_check(
    payload: QuickCheckRequest,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> dict:
    """Open API v1 siêu tốc (< 25ms) dùng cho Chrome Extension MV3, Widget Trường học & lập trình viên."""
    metrics.inc("quick_checks_total")
    try:
        return run_quick_check(payload.url, api_key=x_api_key)
    except UnsafeTargetError as exc:
        metrics.inc("ssrf_blocked_total")
        raise HTTPException(status_code=400, detail={"error_code": "SSRF_BLOCKED", "message": str(exc)}) from exc
    except InvalidUrlError as exc:
        raise HTTPException(status_code=400, detail={"error_code": "INVALID_URL", "message": str(exc)}) from exc


@app.get("/api/demo/pack", tags=["Level 10 - Open API & School Widget"])
async def read_offline_demo_pack() -> dict:
    """Thông tin Gói Demo Dự phòng Ngoại tuyến (Offline Fail-Safe) cho ngày chấm giải ViSEF."""
    return get_offline_demo_pack()


# ======================== v2.1 CHAMPION EDITION: SOI BILL GIẢ ELA, QR BIÊN BẢN A4 & KHO 50 Q&A BGK ========================


@app.post("/api/audit/transfer-bill", tags=["v2.1 - ELA Transfer Bill Shield"])
async def audit_transfer_bill_endpoint(file: UploadFile = File(...)) -> dict:
    """Đột phá v2.1: Kiểm toán ảnh biên lai chuyển khoản bằng Bản đồ nhiệt ELA + Metadata + VietQR (100% trong RAM, 0 lưu đĩa)."""
    raw = await file.read(MAX_UPLOAD_BYTES + 1)
    if not raw:
        raise HTTPException(status_code=400, detail={"error_code": "EMPTY_FILE", "message": "Ảnh biên lai tải lên rỗng."})
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail={"error_code": "FILE_TOO_LARGE", "message": "Ảnh biên lai vượt quá giới hạn 6 MB."})
    try:
        return await asyncio.to_thread(audit_transfer_bill_image, raw, filename=file.filename or "bill.jpg")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail={"error_code": "INVALID_BILL_IMAGE", "message": str(exc)}) from exc


@app.post("/api/audit/transfer-bill/demo", tags=["v2.1 - ELA Transfer Bill Shield"])
async def audit_transfer_bill_demo_endpoint() -> dict:
    """Đột phá v2.1: Chạy 1 chạm mẫu biên lai chuyển khoản mô phỏng bị sửa số tiền (50k -> 50tr) để xem Bản đồ nhiệt ELA."""
    demo_bytes = await asyncio.to_thread(generate_demo_tampered_bill_bytes)
    res = await asyncio.to_thread(audit_transfer_bill_image, demo_bytes, filename="demo_tampered_bill_50m.jpg")
    res["is_demo_sample"] = True
    return res


@app.get("/api/judge/qa-bank", tags=["v2.1 - ViSEF Judge Cockpit"])
async def read_judge_qa_bank(
    q: str = Query(default="", max_length=120),
    limit: int = Query(default=50, ge=1, le=60),
) -> dict:
    """Đột phá v2.1: Tra cứu nhanh Bộ 50 Câu hỏi Phản biện Hội đồng Giám khảo ViSEF/ISEF 2027."""
    return search_judge_qa(query=q, limit=limit)


from pydantic import BaseModel as _PydanticBaseModel
from pydantic import Field as _PydanticField


class FakeNewsAnalyzeRequest(_PydanticBaseModel):
    text: str = _PydanticField(..., min_length=8, max_length=6000)
    title: str = _PydanticField(default="", max_length=300)


@app.post("/api/analyze/fake-news", tags=["v3.0 - Fake News & Rumor Fact-Check"])
async def analyze_fake_news_endpoint(payload: FakeNewsAnalyzeRequest) -> dict:
    """v3.0: Phân tích dấu hiệu tin giả, tin đồn y tế/chính sách tiếng Việt và đề xuất link đối chiếu .gov.vn."""
    try:
        return await analyze_fake_news_text(payload.text, title=payload.title)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail={"error_code": "INVALID_TEXT", "message": str(exc)}) from exc


@app.get("/api/scans/{scan_id}/report-qr.png", tags=["v2.1 - A4 Security Certificate"])
async def get_scan_report_qr_png(scan_id: str, request: Request):
    """Đột phá v2.1: Sinh mã QR PNG trỏ thẳng về liên kết báo cáo cố định /?report={scan_id} để gắn lên Biên bản PDF A4."""
    if not SCAN_ID_RE.match(scan_id):
        raise HTTPException(status_code=400, detail={"error_code": "INVALID_SCAN_ID", "message": "Mã lượt quét không hợp lệ."})
    import io as _io
    import qrcode as _qrcode

    base = str(request.base_url).rstrip("/")
    target = f"{base}/?report={scan_id}"
    img = _qrcode.make(target)
    buf = _io.BytesIO()
    img.save(buf, format="PNG")
    return Response(content=buf.getvalue(), media_type="image/png", headers={"Cache-Control": "public, max-age=3600"})


# ======================== CẤP 11: GIÁM SÁT CERTIFICATE TRANSPARENCY LOGS (CT LOGS) ========================


@app.get("/api/ct/status", tags=["Level 11 - CT Logs Real-Time Monitor"])
async def read_ct_monitor_status() -> dict:
    """Trạng thái trực tuyến của Radar Giám sát Certificate Transparency Logs (Cấp 11)."""
    return get_ct_monitor_status()


@app.get("/api/ct/alerts", tags=["Level 11 - CT Logs Real-Time Monitor"])
async def read_ct_alerts(
    limit: int = Query(default=25, ge=1, le=100),
    brand_id: str | None = Query(default=None),
    source: str | None = Query(default=None),
) -> list[dict]:
    """Hàng đợi Cảnh báo sớm các tên miền vừa phát hành chứng chỉ SSL nghi vấn giả mạo (đã Defanged)."""
    return get_recent_ct_alerts(limit=limit, brand_id=brand_id, source=source)


@app.post("/api/ct/ingest", tags=["Level 11 - CT Logs Real-Time Monitor"])
async def ingest_ct_certificate(payload: CtIngestRequest) -> dict:
    """Đưa 1 sự kiện phát hành chứng chỉ SSL vào động cơ lọc 105 thương hiệu VN + XGBoost ML (< 60s KPI)."""
    return evaluate_ct_certificate_event(
        domains=payload.domains,
        issuer=payload.issuer,
        issued_at=payload.issued_at,
        fingerprint=payload.fingerprint,
        source=payload.source,
        pre_filter=False,
        persist=True,
    )


@app.post("/api/ct/poll-crtsh", tags=["Level 11 - CT Logs Real-Time Monitor"])
async def trigger_crtsh_poll(payload: CtPollRequest | None = None) -> dict:
    """Quét trực tiếp Certificate Transparency Logs công khai (`crt.sh`) cho các thương hiệu Việt Nam trọng điểm."""
    kws = payload.keywords if payload else None
    return await poll_crtsh_live(keywords=kws)


@app.post("/api/ct/demo-burst", tags=["Level 11 - CT Logs Real-Time Monitor"])
async def trigger_ct_demo_burst() -> dict:
    """Chạy mô phỏng 9 chứng chỉ SSL vừa cấp 2–14s trước (6 giả mạo Zero-day + 3 chính chủ đối chứng) chứng minh KPI < 60s & 0% FP."""
    return run_ct_demo_burst()


@app.post("/api/ct/worker/start", tags=["Level 11 - CT Logs Real-Time Monitor"])
async def start_ct_worker() -> dict:
    """Bật worker lắng nghe luồng CertStream WebSocket toàn cầu theo thời gian thực."""
    return await ct_stream_worker.start()


@app.post("/api/ct/worker/stop", tags=["Level 11 - CT Logs Real-Time Monitor"])
async def stop_ct_worker() -> dict:
    """Tắt worker lắng nghe luồng CertStream WebSocket."""
    return await ct_stream_worker.stop()
