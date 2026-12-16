"""
Cấp 71 & 72 (🛡️) — Pháp y Số: Biên bản Bằng chứng Có Mã băm SHA-256 & Soạn Đơn Báo cáo Gỡ Trang Lừa đảo:
- Cấp 71 (`build_forensic_evidence_pack`): Xuất biên bản đầy đủ (URL đã vô hiệu hóa, IP, SSL, tuổi tên miền,
  bằng chứng mã độc, mốc thời gian UTC chuẩn ISO-8601) kèm mã băm niêm phong toàn vẹn **SHA-256** (`< 2 giây`).
- Cấp 72 (`build_takedown_draft`): Tự động trích xuất đầu mối báo cáo lạm dụng (Registrar/Hosting/VNCERT/Cục ATTT)
  và soạn sẵn đơn báo cáo gỡ trang song ngữ **Việt – Anh** sẵn sàng gửi trong `< 10 giây`!
"""

from __future__ import annotations

import hashlib
import json
import time
from datetime import datetime, timezone
from typing import Any

from app.core.security import defang_url


def build_forensic_evidence_pack(scan_dict: dict[str, Any]) -> dict[str, Any]:
    """Cấp 71: Sinh Biên bản Bằng chứng Pháp y Số có mã băm SHA-256 toàn vẹn (< 2 giây)."""
    t0 = time.perf_counter()
    generated_utc = datetime.now(timezone.utc).isoformat()
    dns = scan_dict.get("dns_info") or {}
    ssl = scan_dict.get("ssl_info") or {}
    rdap = scan_dict.get("rdap_info") or {}
    sb = scan_dict.get("sandbox_audit") or {}
    l2 = scan_dict.get("level2_analysis") or {}
    imp = l2.get("brand_impersonation") or {}

    core_payload = {
        "schema_version": "lachanso-forensic-v1.0",
        "generated_utc": generated_utc,
        "scan_id": scan_dict.get("scan_id", ""),
        "scanned_at_utc": scan_dict.get("scanned_at", ""),
        "defanged_url": scan_dict.get("defanged_final_url") or defang_url(str(scan_dict.get("final_url", ""))),
        "registered_domain": dns.get("registered_domain", ""),
        "resolved_ips": dns.get("resolved_ips", []),
        "risk_score": int(scan_dict.get("risk_score", 0)),
        "verdict": scan_dict.get("verdict", ""),
        "verdict_label": scan_dict.get("verdict_label", ""),
        "targeted_brand": imp.get("brand_name") if imp.get("detected") else None,
        "ssl_issuer": ssl.get("issuer"),
        "ssl_valid_to": ssl.get("valid_to"),
        "registrar": rdap.get("registrar"),
        "domain_created_at": rdap.get("created_at"),
        "exfiltration_endpoints": sb.get("exfiltration_endpoints", []),
        "code_evidences": [
            {"category": e.get("category"), "severity": e.get("severity"), "title": e.get("title")}
            for e in (sb.get("code_evidences") or [])[:12]
        ],
        "risk_factors": [
            {"code": f.get("code"), "severity": f.get("severity"), "title": f.get("title")}
            for f in (scan_dict.get("risk_factors") or [])[:12]
        ],
    }

    canonical_json = json.dumps(core_payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    sha256_hash = hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()
    duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    plain_report_vi = (
        "================ BIÊN BẢN BẰNG CHỨNG PHÁP Y SỐ — LÁ CHẮN SỐ ================\n"
        f"• Mã lượt quét (Scan ID) : {core_payload['scan_id']}\n"
        f"• Mốc thời gian quét UTC : {core_payload['scanned_at_utc']}\n"
        f"• Mốc xuất biên bản UTC  : {generated_utc}\n"
        f"• URL đã vô hiệu hóa     : {core_payload['defanged_url']}\n"
        f"• Tên miền gốc / IP      : {core_payload['registered_domain']} | {', '.join(core_payload['resolved_ips']) or 'N/A'}\n"
        f"• Kết luận 5 Tầng AI     : {core_payload['verdict_label']} ({core_payload['risk_score']}/100)\n"
        f"• Thương hiệu bị giả mạo : {core_payload['targeted_brand'] or 'Không rõ / Chung'}\n"
        f"• Nhà đăng ký / SSL CA   : {core_payload['registrar'] or 'N/A'} | {core_payload['ssl_issuer'] or 'N/A'}\n"
        f"• Mã băm niêm phong SHA-256 (Chống sửa đổi):\n  {sha256_hash}\n"
        "============================================================================"
    )

    return {
        "scan_id": core_payload["scan_id"],
        "sha256_integrity_hash": sha256_hash,
        "generated_utc": generated_utc,
        "duration_ms": duration_ms,
        "within_2s_kpi": duration_ms < 2000.0,
        "evidence": core_payload,
        "printable_report_vi": plain_report_vi,
    }


def build_takedown_draft(scan_dict: dict[str, Any]) -> dict[str, Any]:
    """Cấp 72: Soạn đơn báo cáo gỡ trang lừa đảo song ngữ Việt–Anh kèm đầu mối báo cáo (< 10 giây)."""
    t0 = time.perf_counter()
    pack = build_forensic_evidence_pack(scan_dict)
    ev = pack["evidence"]
    registrar = str(ev.get("registrar") or "Domain Registrar Abuse Team")
    reg_domain = str(ev.get("registered_domain") or "")
    defanged = str(ev.get("defanged_url") or "")
    brand = ev.get("targeted_brand") or "a Vietnamese organization / financial brand"
    ips = ", ".join(ev.get("resolved_ips") or []) or "N/A"
    sha = pack["sha256_integrity_hash"]

    # Gợi ý email abuse theo tên registrar phổ biến hoặc chuẩn RFC 2142
    reg_l = registrar.lower()
    abuse_email = "abuse@registrar-domain.example"
    if "namecheap" in reg_l:
        abuse_email = "abuse@namecheap.com"
    elif "godaddy" in reg_l:
        abuse_email = "abuse@godaddy.com"
    elif "cloudflare" in reg_l:
        abuse_email = "abuse@cloudflare.com"
    elif "porkbun" in reg_l:
        abuse_email = "abuse@porkbun.com"
    elif "hostinger" in reg_l:
        abuse_email = "abuse@hostinger.com"
    elif "google" in reg_l or "firebase" in reg_l:
        abuse_email = "abuse@google.com"
    elif "matbao" in reg_l or "mắt bão" in reg_l:
        abuse_email = "abuse@matbao.net"
    elif "pavietnam" in reg_l or "p.a" in reg_l:
        abuse_email = "abuse@pavietnam.vn"
    elif reg_domain.endswith(".vn"):
        abuse_email = "cert@vncert.vn"

    subject_en = f"[ABUSE / PHISHING TAKEDOWN] Malicious domain {reg_domain} impersonating {brand}"
    body_en = (
        f"Dear {registrar} Abuse Team,\n\n"
        f"We are reporting an active phishing / malicious webpage detected by La Chan So (Vietnamese Anti-Phishing Shield):\n"
        f"- Defanged URL: {defanged}\n"
        f"- Registered Domain: {reg_domain}\n"
        f"- Resolved IP(s): {ips}\n"
        f"- Targeted Brand: {brand}\n"
        f"- Risk Assessment: {ev['risk_score']}/100 ({ev['verdict']})\n"
        f"- Observed UTC Timestamp: {ev['scanned_at_utc']}\n"
        f"- Evidence Pack SHA-256: {sha}\n\n"
        "Please investigate and suspend this abusive resource promptly to protect end users from credential/financial theft.\n\n"
        "Best regards,\nLa Chan So Security Report"
    )
    body_vi = (
        f"Kính gửi: Trung tâm VNCERT/CC (canhbao.khonggianmang.vn) & Bộ phận xử lý lạm dụng ({registrar}),\n\n"
        f"Tôi xin trình báo đường dẫn nghi vấn lừa đảo/giả mạo vừa được hệ thống Lá Chắn Số ghi nhận:\n"
        f"- Đường link (đã vô hiệu hóa): {defanged}\n"
        f"- Tên miền / IP máy chủ: {reg_domain} ({ips})\n"
        f"- Thương hiệu bị giả mạo: {ev.get('targeted_brand') or 'Tổ chức tại Việt Nam'}\n"
        f"- Đánh giá rủi ro 5 Tầng AI: {ev['risk_score']}/100 ({ev['verdict_label']})\n"
        f"- Mốc ghi nhận UTC: {ev['scanned_at_utc']}\n"
        f"- Mã băm SHA-256 Biên bản chứng cứ: {sha}\n\n"
        "Kính đề nghị Quý cơ quan xem xét cảnh báo và phối hợp ngăn chặn/gỡ bỏ để bảo vệ người dân.\n"
        "Trân trọng cảm ơn."
    )

    duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "scan_id": ev["scan_id"],
        "suggested_abuse_email": abuse_email,
        "vn_reporting_portals": [
            {"name": "Cổng Cảnh báo An toàn Thông tin Việt Nam (Cục ATTT)", "url": "https://canhbao.khonggianmang.vn/"},
            {"name": "Trung tâm VNCERT/CC", "url": "https://vncert.vn/"},
        ],
        "subject_en": subject_en,
        "draft_vi": body_vi,
        "draft_en": body_en,
        "sha256_integrity_hash": sha,
        "duration_ms": duration_ms,
        "within_10s_kpi": duration_ms < 10000.0,
    }
