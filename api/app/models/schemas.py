"""Lược đồ dữ liệu chuẩn Pydantic v2 cho Lá Chắn Số API (Cấp 1)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class ScanRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048, description="Đường link cần kiểm tra an toàn.")
    deep_scan: bool = Field(
        default=True,
        description="Bật AI Trinh sát Hộp cát Playwright (Cấp 3–4): chụp ảnh Desktop/Mobile & kiểm toán mã nguồn.",
    )
    force_refresh: bool = Field(
        default=False,
        description="Cấp 82: Bỏ qua bộ nhớ đệm thông minh theo mức rủi ro và quét mới hoàn toàn.",
    )


class RedirectHop(BaseModel):
    step: int
    url: str
    defanged_url: str
    status_code: int | None = None
    is_shortener: bool = False
    note: str | None = None


class DnsInfo(BaseModel):
    hostname: str
    unicode_hostname: str
    registered_domain: str
    resolved_ips: list[str] = Field(default_factory=list)
    is_resolved: bool = False
    is_ip_literal: bool = False
    is_punycode: bool = False
    error: str | None = None


class SslInfo(BaseModel):
    uses_https: bool = False
    is_valid: bool | None = None
    issuer: str | None = None
    subject_cn: str | None = None
    subject_org: str | None = None
    cert_type: Literal["EV", "OV", "DV", "unknown"] = "unknown"
    cert_type_label_vi: str | None = None
    cert_age_days: int | None = None
    is_newly_issued_dv: bool = False
    san_count: int = 0
    tls_version: str | None = None
    valid_from: str | None = None
    valid_to: str | None = None
    days_remaining: int | None = None
    error: str | None = None


class FreeHostingInfo(BaseModel):
    is_free_hosting: bool = False
    platform_domain: str | None = None
    platform_name: str | None = None
    category: str | None = None
    category_label_vi: str | None = None
    abuse_suspected: bool = False
    risk_delta: int = 0
    matched_brand_in_slug: str | None = None
    matched_lures: list[str] = Field(default_factory=list)
    explanation_vi: str | None = None


class InfraProfileInfo(BaseModel):
    available: bool = False
    primary_ip: str | None = None
    country_code: str | None = None
    country_name: str | None = None
    country_display: str | None = None
    city: str | None = None
    asn: str | None = None
    asn_org: str | None = None
    nameservers: list[str] = Field(default_factory=list)
    note_vi: str | None = None


class SecurityHeadersInfo(BaseModel):
    available: bool = False
    grade: str = "N/A"
    score: int = 0
    present_headers: list[str] = Field(default_factory=list)
    missing_headers: list[str] = Field(default_factory=list)
    summary_vi: str | None = None


class EmailAuthInfo(BaseModel):
    available: bool = False
    has_spf: bool = False
    has_dmarc: bool = False
    dmarc_policy: str | None = None
    spoofing_protection: Literal["strong", "partial", "weak", "unknown"] = "unknown"
    summary_vi: str | None = None


class WaybackHistoryInfo(BaseModel):
    available: bool = False
    has_history: bool = False
    first_archived_year: int | None = None
    first_archived_date: str | None = None
    archive_url: str | None = None
    summary_vi: str | None = None


class RdapInfo(BaseModel):
    available: bool = False
    registrar: str | None = None
    created_at: str | None = None
    updated_at: str | None = None
    expires_at: str | None = None
    domain_age_days: int | None = None
    statuses: list[str] = Field(default_factory=list)
    error: str | None = None


class ThreatSourceStatus(BaseModel):
    source: str
    status: Literal["clean", "malicious", "unconfigured", "error"]
    detail: str


class ThreatIntelResult(BaseModel):
    is_malicious: bool = False
    is_official_whitelisted: bool = False
    official_brand_name: str | None = None
    matched_sources: list[str] = Field(default_factory=list)
    sources_checked: list[ThreatSourceStatus] = Field(default_factory=list)


class RiskFactor(BaseModel):
    code: str
    severity: Literal["positive", "info", "warning", "danger"]
    score_delta: int
    title: str
    explanation: str


class UrlAnatomySegment(BaseModel):
    part: Literal["scheme", "subdomain", "sld", "tld", "port", "path", "query"]
    label_vi: str
    value: str
    status: Literal["safe", "neutral", "warning", "danger"]
    note: str


class BrandImpersonationInfo(BaseModel):
    detected: bool = False
    brand_id: str | None = None
    brand_name: str | None = None
    brand_category: str | None = None
    official_domains: list[str] = Field(default_factory=list)
    technique: str | None = None
    technique_label_vi: str | None = None
    confidence: float = 0.0
    similarity: float = 0.0
    min_edit_distance: int | None = None
    explanation_vi: str | None = None


class Level2AnalysisResult(BaseModel):
    feature_count: int
    heuristic_score: int = Field(..., ge=0, le=100)
    matched_phishing_keywords: list[str] = Field(default_factory=list)
    suspicious_file_extension: str | None = None
    high_risk_tld: bool = False
    hostname_entropy: float = 0.0
    brand_impersonation: BrandImpersonationInfo
    url_anatomy: list[UrlAnatomySegment] = Field(default_factory=list)
    feature_vector: dict[str, int | float] = Field(default_factory=dict)


class NetworkRequestLog(BaseModel):
    method: str
    defanged_url: str
    domain: str = ""
    resource_type: str = "other"
    status: int | None = None
    is_cross_origin: bool = False
    is_suspicious: bool = False
    blocked: bool = False


class CodeRiskEvidence(BaseModel):
    rule_id: str
    category: str
    severity: Literal["info", "warning", "danger"]
    title_vi: str
    explanation_vi: str
    location: str
    line_number: int | None = None
    code_snippet: str
    decoded_payload: str | None = None


class SensitiveFormAudit(BaseModel):
    form_index: int = 1
    fields_detected: list[str] = Field(default_factory=list)
    action_url: str = ""
    defanged_action: str = ""
    destination_domain: str = ""
    is_cross_origin: bool = False
    destination_type: Literal[
        "same_origin",
        "cross_origin",
        "telegram_bot",
        "discord_webhook",
        "google_forms",
        "js_handler",
        "unknown",
    ] = "same_origin"
    risk_level: Literal["safe", "warning", "danger"] = "safe"
    summary_vi: str = ""


class PhishingKitMatchInfo(BaseModel):
    simhash_hex: str = "0000000000000000"
    matched: bool = False
    kit_id: str | None = None
    kit_name_vi: str | None = None
    hamming_distance: int | None = None
    explanation_vi: str | None = None


class ThirdPartyScriptEntry(BaseModel):
    domain: str
    defanged_src: str
    classification: Literal["same_origin", "trusted_cdn", "unknown_external"]
    label_vi: str


class DgaInfo(BaseModel):
    is_dga: bool = False
    dga_score: int = 0
    label_checked: str = ""
    reason_vi: str | None = None


class FileAuditFinding(BaseModel):
    rule_id: str
    severity: Literal["info", "warning", "danger"]
    title_vi: str
    explanation_vi: str


class FileAuditResult(BaseModel):
    filename: str
    file_type: Literal["apk", "pdf", "office", "zip", "executable_or_script", "other"]
    size_bytes: int
    sha256: str
    risk_score: int = Field(..., ge=0, le=100)
    verdict: Literal["safe", "suspicious", "dangerous"]
    verdict_label: str
    summary_vi: str
    recommendation_vi: str
    apk_package_name: str | None = None
    apk_permissions: list[str] = Field(default_factory=list)
    dangerous_permissions: list[dict] = Field(default_factory=list)
    extracted_urls: list[str] = Field(default_factory=list)
    archive_entries_count: int = 0
    findings: list[FileAuditFinding] = Field(default_factory=list)


class PreviewAnnotation(BaseModel):
    id: str
    severity: Literal["danger", "warning", "info"] = "danger"
    label_vi: str
    detail_vi: str = ""
    x_pct: float = Field(..., ge=0.0, le=100.0)
    y_pct: float = Field(..., ge=0.0, le=100.0)
    w_pct: float = Field(..., ge=1.0, le=100.0)
    h_pct: float = Field(..., ge=1.0, le=100.0)
    source: Literal["dom_bbox", "heuristic_layout"] = "heuristic_layout"


class OfficialComparisonInfo(BaseModel):
    triggered: bool = False
    brand_id: str | None = None
    brand_name: str = ""
    brand_category: str = ""
    suspect_domain: str = ""
    official_domain: str = ""
    official_url: str = ""
    verified_date: str = ""
    suspect_ssl_summary: str = ""
    official_ssl_expected: str = ""
    suspect_age_summary: str = ""
    official_age_expected: str = ""
    mismatch_summary_vi: str = ""


class VietQrEmvcoInfo(BaseModel):
    is_valid_emvco: bool = False
    crc_valid: bool | None = None
    bank_bin: str | None = None
    bank_name: str | None = None
    account_number: str | None = None
    service_code: str | None = None
    service_label_vi: str | None = None
    amount_vnd: str | None = None
    amount_formatted_vi: str | None = None
    currency_code: str | None = None
    merchant_name: str | None = None
    merchant_city: str | None = None
    purpose_vi: str | None = None


class MultiQrItem(BaseModel):
    index: int
    qr_type: Literal["url", "vietqr_payment", "text", "phone_or_sms", "wifi", "unknown"]
    raw_content_safe: str
    risk_score: int = 0
    verdict: Literal["safe", "suspicious", "dangerous"] = "safe"
    summary_vi: str = ""
    vietqr_info: VietQrEmvcoInfo | None = None
    extracted_url_defanged: str | None = None


class OcrExtractedLink(BaseModel):
    raw_url: str
    defanged_url: str
    normalized_url: str
    quick_risk_score: int = 0
    quick_verdict: Literal["safe", "suspicious", "dangerous"] = "safe"
    quick_note_vi: str = ""


class OcrExtractResult(BaseModel):
    engine_mode: str = "local_ocr_fallback"
    extracted_text: str = ""
    extracted_links: list[OcrExtractedLink] = Field(default_factory=list)
    extracted_phones: list[dict] = Field(default_factory=list)
    qr_payloads_found: list[str] = Field(default_factory=list)
    summary_vi: str = ""


class SandboxAuditResult(BaseModel):
    executed: bool = False
    is_lab_simulation: bool = False
    duration_ms: int = 0
    browser_engine: str = "chromium"
    final_rendered_url: str = ""
    defanged_rendered_url: str = ""
    page_title: str = ""
    http_status: int | None = None
    desktop_preview_url: str | None = None
    mobile_preview_url: str | None = None
    code_risk_score: int = Field(default=0, ge=0, le=100)
    obfuscation_score: int = Field(default=0, ge=0, le=100)
    deobfuscation_layers: int = 0
    deobfuscation_techniques: list[str] = Field(default_factory=list)
    syntax_evasion_calls: list[str] = Field(default_factory=list)
    comments_stripped_count: int = 0
    scripts_analyzed_count: int = 0
    sensitive_forms_count: int = 0
    hidden_iframes_count: int = 0
    blocked_downloads_count: int = 0
    ssrf_subrequests_blocked: int = 0
    cloaking_detected: bool = False
    cloaking_summary: str | None = None
    dom_mutation_delta: dict[str, int] = Field(default_factory=dict)
    prompt_injection_detected: bool = False
    sandbox_visibility: Literal["full", "gated_by_captcha", "limited", "not_executed"] = "full"
    bot_gate_detected: bool = False
    bot_gate_provider: str | None = None
    bot_gate_explanation_vi: str | None = None
    fake_captcha_clickfix_detected: bool = False
    phishing_kit_match: PhishingKitMatchInfo | None = None
    bitb_detected: bool = False
    web3_drainer_detected: bool = False
    dark_patterns: list[str] = Field(default_factory=list)
    permission_abuses: list[str] = Field(default_factory=list)
    sensitive_forms_audit: list[SensitiveFormAudit] = Field(default_factory=list)
    form_audit_summary_vi: str | None = None
    third_party_scripts: list[ThirdPartyScriptEntry] = Field(default_factory=list)
    preview_annotations: list[PreviewAnnotation] = Field(default_factory=list)
    analysis_coverage_vi: str = ""
    exfiltration_endpoints: list[str] = Field(default_factory=list)
    ai_auditor_mode: str = "deterministic_ai_auditor"
    ai_verdict_summary_vi: str = ""
    ai_technical_notes_vi: list[str] = Field(default_factory=list)
    code_evidences: list[CodeRiskEvidence] = Field(default_factory=list)
    network_requests: list[NetworkRequestLog] = Field(default_factory=list)
    error: str | None = None


class VisionAuditResult(BaseModel):
    executed: bool = False
    duration_ms: int = 0
    engine_mode: str = "local_cv_brand_vault"
    vault_brands_count: int = 0
    visual_impersonation_detected: bool = False
    visual_risk_score: int = Field(default=0, ge=0, le=100)
    matched_brand_id: str | None = None
    matched_brand_name: str | None = None
    matched_official_domains: list[str] = Field(default_factory=list)
    visual_similarity: float = 0.0
    phash_distance: int | None = None
    color_histogram_similarity: float = 0.0
    palette_similarity: float = 0.0
    is_canvas_or_image_phish: bool = False
    has_login_or_otp_ui: bool = False
    urgency_tactics_vi: list[str] = Field(default_factory=list)
    visual_summary_vi: str = ""


class ShapFeatureImpact(BaseModel):
    feature: str
    label_vi: str
    value: float
    shap_value: float
    direction: Literal["increase_risk", "decrease_risk"]


class MlPredictionResult(BaseModel):
    executed: bool = False
    model_name: str = "LightGBM"
    model_version: str = "6.0.0"
    inference_ms: float = 0.0
    phishing_probability: float = 0.0
    ml_risk_score: int = Field(default=0, ge=0, le=100)
    top_shap_factors: list[ShapFeatureImpact] = Field(default_factory=list)
    dataset_info: str = "VN-SafeURL-10K (37 đặc trưng, Temporal Split)"
    error: str | None = None


class RiskFusionBreakdown(BaseModel):
    layer1_threat_infra_score: int = Field(default=0, ge=0, le=100)
    layer2_url_ml_score: int = Field(default=0, ge=0, le=100)
    layer3_4_sandbox_code_score: int = Field(default=0, ge=0, le=100)
    layer4_vision_score: int = Field(default=0, ge=0, le=100)
    applied_weights: dict[str, float] = Field(default_factory=dict)
    weighted_base_score: int = Field(default=0, ge=0, le=100)
    veto_triggered: bool = False
    veto_reason_vi: str | None = None
    final_fused_score: int = Field(default=0, ge=0, le=100)


class XaiExplanation(BaseModel):
    engine_mode: str = "deterministic_xai_vi"
    simple_headline_vi: str = ""
    simple_bullets_vi: list[str] = Field(default_factory=list)
    action_command_vi: str = ""
    speech_text_vi: str = ""
    family_share_text_vi: str = ""
    counterfactual_vi: str = ""


class LabScenarioSummary(BaseModel):
    id: str
    title: str
    short_label: str
    defanged_url: str
    expected_verdict: str
    description: str


class ShopTrustResult(BaseModel):
    triggered: bool = False
    trust_score: int = Field(default=0, ge=0, le=100)
    trust_level: Literal["high", "medium", "low", "none"] = "none"
    trust_label_vi: str = ""
    summary_vi: str = ""
    positive_signals_vi: list[str] = Field(default_factory=list)
    warning_signals_vi: list[str] = Field(default_factory=list)


class TemporalDiffInfo(BaseModel):
    has_previous_scan: bool = False
    previous_scan_id: str | None = None
    previous_scanned_at: str | None = None
    previous_risk_score: int | None = None
    previous_verdict: str | None = None
    risk_score_delta: int = 0
    changed: bool = False
    changes_vi: list[str] = Field(default_factory=list)
    summary_vi: str = ""


class ScanResult(BaseModel):
    scan_id: str
    scanned_at: str
    duration_ms: int
    input_url: str
    normalized_url: str
    final_url: str
    defanged_final_url: str
    risk_score: int = Field(..., ge=0, le=100)
    verdict: Literal["safe", "suspicious", "dangerous"]
    verdict_label: str
    summary_vi: str
    recommendation_vi: str
    was_shortened: bool = False
    redirect_chain: list[RedirectHop] = Field(default_factory=list)
    threat_intel: ThreatIntelResult
    dns_info: DnsInfo
    ssl_info: SslInfo
    rdap_info: RdapInfo
    free_hosting_info: FreeHostingInfo | None = None
    dga_info: DgaInfo | None = None
    infra_profile: InfraProfileInfo | None = None
    security_headers: SecurityHeadersInfo | None = None
    email_auth: EmailAuthInfo | None = None
    wayback_history: WaybackHistoryInfo | None = None
    cleaned_final_url: str | None = None
    stripped_trackers: list[str] = Field(default_factory=list)
    level2_analysis: Level2AnalysisResult | None = None
    sandbox_audit: SandboxAuditResult | None = None
    vision_audit: VisionAuditResult | None = None
    ml_prediction: MlPredictionResult | None = None
    risk_fusion: RiskFusionBreakdown | None = None
    xai_explanation: XaiExplanation | None = None
    official_comparison: OfficialComparisonInfo | None = None
    shop_trust: ShopTrustResult | None = None
    temporal_diff: TemporalDiffInfo | None = None
    confidence_score: int = Field(default=85, ge=0, le=100)
    confidence_label_vi: str = "Độ chắc chắn cao"
    pii_redacted_fields: list[str] = Field(default_factory=list)
    from_cache: bool = False
    risk_factors: list[RiskFactor] = Field(default_factory=list)


class ScanHistoryItem(BaseModel):
    scan_id: str
    scanned_at: str
    defanged_final_url: str
    registered_domain: str
    risk_score: int
    verdict: Literal["safe", "suspicious", "dangerous"]
    verdict_label: str


class FeedItemStatus(BaseModel):
    source: str
    entry_count: int
    last_synced_at: str | None = None
    status: str
    detail: str | None = None


class FeedStatusResponse(BaseModel):
    total_entries: int
    feeds: list[FeedItemStatus]
    optional_apis: dict[str, bool]


class BrandRegistrySummary(BaseModel):
    total_brands: int
    total_official_domains: int
    categories: dict[str, int]


class HealthResponse(BaseModel):
    status: str
    app_name: str
    version: str
    level: str
    threat_entries_loaded: int
    brands_protected: int = 0
    features_extracted: int = 37
    vision_vault_brands: int = 0
    ml_model_loaded: bool = False
    uptime_seconds: float = 0.0
    db_persistence_mode: str = "local_sqlite"


class QrScanResult(BaseModel):
    decoded: bool
    qr_type: Literal["url", "vietqr_payment", "text", "phone_or_sms", "wifi", "unknown"]
    raw_content_safe: str
    extracted_url_defanged: str | None = None
    vietqr_bank_name: str | None = None
    vietqr_details: VietQrEmvcoInfo | None = None
    qr_count: int = 0
    overlay_tampering_suspected: bool = False
    multi_qr_items: list[MultiQrItem] = Field(default_factory=list)
    warning_vi: str
    recommendation_vi: str
    risk_score: int = Field(default=0, ge=0, le=100)
    verdict: Literal["safe", "suspicious", "dangerous"] = "safe"
    url_scan_result: ScanResult | None = None


class ScamAnalyzeRequest(BaseModel):
    text: str = Field(default="", max_length=6000, description="Nội dung tin nhắn SMS/Zalo/Email cần phân tích.")
    source_channel: str = Field(default="zalo_sms", max_length=40)


class ScamScenarioMatch(BaseModel):
    scenario_id: str
    title_vi: str
    severity: Literal["warning", "danger"]
    matched_phrases: list[str] = Field(default_factory=list)
    explanation_vi: str


class ScamAnalysisResult(BaseModel):
    risk_score: int = Field(..., ge=0, le=100)
    verdict: Literal["safe", "suspicious", "dangerous"]
    verdict_label: str
    engine_mode: str = "local_scam_nlp"
    extracted_text: str = ""
    extracted_urls_defanged: list[str] = Field(default_factory=list)
    extracted_links_scan_ready: list[OcrExtractedLink] = Field(default_factory=list)
    extracted_phones: list[dict] = Field(default_factory=list)
    url_risk_highlights: list[dict] = Field(default_factory=list)
    matched_scenarios: list[ScamScenarioMatch] = Field(default_factory=list)
    manipulation_tactics_vi: list[str] = Field(default_factory=list)
    summary_vi: str
    recommendation_vi: str
    speech_text_vi: str


class CommunityReportRequest(BaseModel):
    url: str = Field(..., min_length=4, max_length=2048)
    category: str = Field(default="phishing", max_length=60)
    reporter_alias: str = Field(default="Hiệp sĩ Ẩn danh", max_length=60)
    note: str = Field(default="", max_length=500)


class CommunityReportResponse(BaseModel):
    report_id: str
    created_at: str
    defanged_url: str
    registered_domain: str
    category: str
    reporter_alias: str
    verification_status: Literal["verified_malicious", "needs_review", "rejected_clean"]
    ai_risk_score: int
    verification_note_vi: str
    targeted_brand: str | None = None


class CommunityRadarResponse(BaseModel):
    total_reports: int
    verified_malicious_count: int
    rejected_false_reports_count: int
    top_targeted_brands: list[dict]
    top_categories: list[dict]
    recent_verified_reports: list[CommunityReportResponse]


class SimulatorSubmitRequest(BaseModel):
    player_name: str = Field(default="Học sinh THPT", max_length=60)
    school_or_class: str = Field(default="THPT", max_length=80)
    mode: Literal["quick6", "full18"] = Field(default="full18")
    answers: list[dict] = Field(..., description="Danh sách [{id, choice}] với choice là 'safe' hoặc 'scam'")


class SurveySubmitRequest(BaseModel):
    participant_group: Literal["hoc_sinh", "phu_huynh_gv", "nguoi_cao_tuoi"]
    pre_test_score: int = Field(..., ge=0, le=10)
    post_test_score: int = Field(..., ge=0, le=10)
    sus_answers: list[int] = Field(..., min_length=10, max_length=10, description="10 câu thang đo SUS từ 1 đến 5")
    xai_clarity_rating: int = Field(default=5, ge=1, le=5)
    feedback_note: str = Field(default="", max_length=500)
    consent_agreed: bool = Field(
        default=True,
        description="Cấp 38: Đồng thuận tham gia nghiên cứu ẩn danh (bắt buộc True, 0 PII).",
    )
    survey_round: Literal["round1", "round2"] = Field(
        default="round1",
        description="Đợt thu thập thực địa (round1: N>=100 Đợt 1, round2: N>=300 Đợt 2).",
    )


class ScanFeedbackRequest(BaseModel):
    scan_id: str = Field(..., min_length=4, max_length=64)
    is_accurate: bool = Field(..., description="True = Đúng rồi (👍), False = Chưa chính xác (👎)")
    predicted_verdict: Literal["safe", "suspicious", "dangerous", "unknown"] = Field(default="unknown")
    reported_expected_verdict: Literal["safe", "suspicious", "dangerous", ""] = Field(default="")
    note: str = Field(default="", max_length=400)


class AbTrialSubmitRequest(BaseModel):
    variant: Literal["A_score_only", "B_xai_vi"]
    participant_group: Literal["hoc_sinh", "phu_huynh_gv", "nguoi_cao_tuoi"] = Field(default="hoc_sinh")
    answers: list[dict[str, str]] = Field(
        ...,
        min_length=1,
        max_length=12,
        description="Danh sách [{id, action}] với action là 'block' hoặc 'open'",
    )
    avg_decision_seconds: float = Field(default=8.0, ge=0.5, le=300.0)
    confidence_rating: int = Field(default=4, ge=1, le=5)


class LinkBatchAuditRequest(BaseModel):
    content: str = Field(..., min_length=3, max_length=25000, description="Nội dung tin nhắn/HTML/Markdown chứa liên kết")


class JobScamRequest(BaseModel):
    text: str = Field(..., min_length=5, max_length=12000, description="Nội dung tin tuyển dụng cần kiểm tra")


class SafetyQaRequest(BaseModel):
    question: str = Field(..., min_length=3, max_length=1000, description="Câu hỏi tình huống an toàn mạng")


class CallTextAnalyzeRequest(BaseModel):
    transcript: str = Field(..., min_length=5, max_length=12000, description="Nội dung lời thoại cuộc gọi tiếng Việt")


class EmergencyTriageRequest(BaseModel):
    incident_type: Literal["clicked_only", "entered_creds_otp", "installed_apk", "transferred_money"]
    shared_sensitive: Literal["none", "password_otp", "cccd_card", "unsure"] = Field(default="unsure")
    bank_query: str = Field(default="", max_length=80)


class FamilyPairRequest(BaseModel):
    guardian_name: str = Field(..., min_length=2, max_length=60)
    telegram_chat_id: str = Field(..., min_length=3, max_length=48)
    senior_label: str = Field(default="Ông/Bà trong gia đình", max_length=60)


class FamilyConfirmRequest(BaseModel):
    pair_code: str = Field(..., min_length=4, max_length=16)
    consent_agreed: bool = Field(default=True)


class FamilyAlertDispatchRequest(BaseModel):
    pair_code: str = Field(..., min_length=4, max_length=16)
    defanged_url: str = Field(..., min_length=3, max_length=2048)
    risk_score: int = Field(..., ge=0, le=100)
    verdict_label: str = Field(default="Nguy hiểm cao", max_length=80)
    summary_vi: str = Field(default="", max_length=500)


class BatchScanRequest(BaseModel):
    urls: list[str] = Field(..., min_length=1, max_length=200, description="Danh sách tối đa 200 URL cần quét hàng loạt (< 30 giây)")


class WatchlistCreateRequest(BaseModel):
    domain: str = Field(..., min_length=3, max_length=255)
    org_name: str = Field(..., min_length=2, max_length=100)
    contact_channel: str = Field(default="", max_length=120)


class FpDisputeRequest(BaseModel):
    url: str = Field(..., min_length=4, max_length=2048)
    owner_org: str = Field(..., min_length=2, max_length=100)
    contact_email: str = Field(default="", max_length=120)
    reason_vi: str = Field(..., min_length=5, max_length=500)


class ApiKeyIssueRequest(BaseModel):
    owner_name: str = Field(..., min_length=2, max_length=80)
    organization: str = Field(default="Trường THPT / CLB STEM", max_length=100)


class QuickCheckRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048)


class CtIngestRequest(BaseModel):
    domains: list[str] = Field(..., min_length=1, max_length=30, description="Danh sách SAN domain trong chứng chỉ SSL")
    issuer: str = Field(default="Let's Encrypt", max_length=120)
    issued_at: str | float | int | None = Field(default=None, description="Mốc thời gian cấp SSL (ISO-8601 hoặc UNIX epoch)")
    fingerprint: str = Field(default="", max_length=64)
    source: str = Field(default="ct_ingest", max_length=32)


class CtPollRequest(BaseModel):
    keywords: list[str] = Field(
        default_factory=lambda: ["vietcombank", "vneid", "mbbank", "momo"],
        max_length=6,
        description="Danh sách từ khóa thương hiệu cần quét trên CT Logs công khai crt.sh",
    )
