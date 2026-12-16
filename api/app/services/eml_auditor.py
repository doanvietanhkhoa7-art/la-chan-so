"""
Cấp 42 (🛡️) — Bộ Kiểm toán File Email Gốc `.eml` (100% Trong RAM · `< 2 giây`):
- Phân tích header chuẩn RFC 5322 bằng thư viện chuẩn Python `email`:
  * Phát hiện giả mạo Display Name (tên hiển thị "Vietcombank" / "Tổng cục Thuế" nhưng đuôi mail lạ)
  * Phát hiện bất khớp `From` vs `Reply-To` vs `Return-Path`
  * Đọc kết quả xác thực `Authentication-Results` (`SPF`, `DKIM`, `DMARC` fail/softfail/pass)
- Quét toàn bộ liên kết trong thân email (bao gồm bắt chữ hiển thị khác link thật & lột link bọc — Cấp 41)
- Kiểm tra tĩnh mọi tệp đính kèm trong email (`.apk`, `.pdf`, `.docm`, `.zip`, `.pdf.exe`) qua `file_auditor.py` (Cấp 28–29)!
"""

from __future__ import annotations

import email
import time
from email import policy
from email.utils import parseaddr
from typing import Any

from app.services.brand_detector import load_brands_registry
from app.services.file_auditor import audit_uploaded_file_bytes, build_demo_sample_file
from app.services.message_link_auditor import audit_links_in_message

MAX_EML_BYTES = 12 * 1024 * 1024


def _domain_of_email(addr: str) -> str:
    _, email_addr = parseaddr(addr or "")
    if "@" not in email_addr:
        return ""
    return email_addr.rsplit("@", 1)[1].strip().lower()


def _parse_auth_results(auth_headers: list[str]) -> dict[str, str]:
    joined = " ; ".join(auth_headers).lower()
    out = {"spf": "none", "dkim": "none", "dmarc": "none"}
    for proto in ("spf", "dkim", "dmarc"):
        for state in ("fail", "softfail", "permerror", "temperror", "pass", "neutral", "none"):
            if f"{proto}={state}" in joined:
                out[proto] = state
                break
    return out


def audit_eml_bytes(raw_bytes: bytes, *, filename: str = "message.eml") -> dict[str, Any]:
    """Kiểm toán tĩnh tệp email `.eml` trong RAM (< 2s, 0% thực thi)."""
    t0 = time.perf_counter()
    if not raw_bytes:
        raise ValueError("Tệp email .eml rỗng.")
    if len(raw_bytes) > MAX_EML_BYTES:
        raise ValueError("Tệp email .eml vượt quá giới hạn an toàn 12 MB.")

    msg = email.message_from_bytes(raw_bytes, policy=policy.default)
    subject = str(msg.get("Subject") or "(Không có tiêu đề)")[:240]
    from_raw = str(msg.get("From") or "")
    reply_to_raw = str(msg.get("Reply-To") or "")
    return_path_raw = str(msg.get("Return-Path") or "")
    date_raw = str(msg.get("Date") or "")
    auth_headers = [str(v) for v in (msg.get_all("Authentication-Results") or [])]

    display_name, from_email = parseaddr(from_raw)
    from_domain = _domain_of_email(from_raw)
    reply_domain = _domain_of_email(reply_to_raw)
    return_domain = _domain_of_email(return_path_raw)
    auth_status = _parse_auth_results(auth_headers)

    findings: list[dict[str, str]] = []
    risk_score = 0

    # 1. Kiểm tra SPF / DKIM / DMARC
    failed_protos = [p.upper() for p, st in auth_status.items() if st in ("fail", "softfail", "permerror")]
    if failed_protos:
        risk_score += 38 if ("DMARC" in failed_protos or "SPF" in failed_protos) else 25
        findings.append(
            {
                "code": "EMAIL_AUTH_FAILED",
                "severity": "danger",
                "title_vi": f"Xác thực nguồn gốc email THẤT BẠI ({', '.join(failed_protos)})",
                "explanation_vi": (
                    "Máy chủ nhận email báo lỗi SPF/DKIM/DMARC — dấu hiệu rất mạnh cho thấy địa chỉ người gửi đã bị giả mạo!"
                ),
            }
        )
    elif all(auth_status[p] == "pass" for p in ("spf", "dkim", "dmarc")):
        findings.append(
            {
                "code": "EMAIL_AUTH_PASS",
                "severity": "info",
                "title_vi": "Xác thực SPF / DKIM / DMARC đều hợp lệ (PASS)",
                "explanation_vi": "Header máy chủ xác nhận email gửi đúng từ hạ tầng ủy quyền của tên miền người gửi.",
            }
        )

    # 2. Kiểm tra bất khớp From vs Reply-To / Return-Path
    if reply_domain and from_domain and reply_domain != from_domain:
        risk_score += 28
        findings.append(
            {
                "code": "REPLY_TO_MISMATCH",
                "severity": "warning",
                "title_vi": f"Địa chỉ trả lời (Reply-To: {reply_domain}) khác với Người gửi (From: {from_domain})",
                "explanation_vi": "Kẻ lừa đảo thường giả địa chỉ From rồi cài Reply-To sang hộp thư cá nhân để hứng phản hồi.",
            }
        )
    if return_domain and from_domain and not (return_domain == from_domain or return_domain.endswith("." + from_domain)):
        risk_score += 18
        findings.append(
            {
                "code": "RETURN_PATH_MISMATCH",
                "severity": "warning",
                "title_vi": f"Miền kỹ thuật Return-Path ({return_domain}) không khớp miền From ({from_domain})",
                "explanation_vi": "Email thực tế được phát đi từ một máy chủ/tên miền khác với tên miền hiển thị cho người nhận.",
            }
        )

    # 3. Phát hiện Display Name mạo danh 244 thương hiệu VN nhưng đuôi mail không chính chủ
    disp_lower = (display_name or "").lower()
    if disp_lower and from_domain:
        for brand in load_brands_registry():
            b_name_l = brand.name.lower()
            if b_name_l in disp_lower or any(len(k) >= 5 and k in disp_lower for k in brand.keywords):
                is_official_sender = any(
                    from_domain == od or from_domain.endswith("." + od) for od in brand.official_domains
                )
                if not is_official_sender:
                    risk_score += 55
                    findings.append(
                        {
                            "code": "DISPLAY_NAME_BRAND_SPOOF",
                            "severity": "danger",
                            "title_vi": f"Tên hiển thị mạo danh '{brand.name}' nhưng email thật là '@{from_domain}'!",
                            "explanation_vi": (
                                f"Tổ chức chính thức {brand.name} chỉ dùng tên miền {', '.join(brand.official_domains[:2])}, "
                                f"KHÔNG dùng hộp thư @{from_domain}."
                            ),
                        }
                    )
                break

    # 4. Tách thân email (text/html + text/plain) & Tệp đính kèm
    body_chunks: list[str] = []
    attachments_audited: list[dict[str, Any]] = []
    if msg.is_multipart():
        for part in msg.walk():
            cdisp = str(part.get_content_disposition() or "").lower()
            ctype = str(part.get_content_type() or "").lower()
            fname = part.get_filename()
            if fname or cdisp == "attachment":
                payload = part.get_payload(decode=True) or b""
                if payload and len(payload) <= MAX_EML_BYTES:
                    fa = audit_uploaded_file_bytes(fname or "attachment.bin", payload)
                    attachments_audited.append(
                        {
                            "filename": fa.filename,
                            "file_type": fa.file_type,
                            "risk_score": fa.risk_score,
                            "verdict": fa.verdict,
                            "verdict_label": fa.verdict_label,
                            "summary_vi": fa.summary_vi,
                        }
                    )
                    if fa.verdict == "dangerous":
                        risk_score = max(risk_score + 45, 88)
                        findings.append(
                            {
                                "code": "MALICIOUS_ATTACHMENT",
                                "severity": "danger",
                                "title_vi": f"Tệp đính kèm nguy hiểm: {fa.filename} ({fa.risk_score}/100)",
                                "explanation_vi": fa.summary_vi,
                            }
                        )
                    elif fa.verdict == "suspicious":
                        risk_score += 22
            elif ctype in ("text/plain", "text/html"):
                try:
                    content_str = part.get_content()
                    if isinstance(content_str, str):
                        body_chunks.append(content_str)
                except Exception:
                    raw_p = part.get_payload(decode=True) or b""
                    body_chunks.append(raw_p.decode("utf-8", errors="ignore"))
    else:
        try:
            content_str = msg.get_content()
            if isinstance(content_str, str):
                body_chunks.append(content_str)
        except Exception:
            raw_p = msg.get_payload(decode=True) or b""
            body_chunks.append(raw_p.decode("utf-8", errors="ignore"))

    link_audit = audit_links_in_message("\n".join(body_chunks))
    if link_audit["mismatch_count"] > 0:
        risk_score = max(risk_score + 45, 90)
        findings.append(
            {
                "code": "EML_ANCHOR_MISMATCH",
                "severity": "danger",
                "title_vi": f"Phát hiện {link_audit['mismatch_count']} liên kết ngụy trang chữ hiển thị khác đích thật trong email!",
                "explanation_vi": "Thư chứa liên kết giả chữ tên miền uy tín nhưng bấm vào sẽ chuyển sang trang lừa đảo.",
            }
        )
    elif link_audit["dangerous_count"] > 0:
        risk_score = max(risk_score + 40, 82)
        findings.append(
            {
                "code": "EML_DANGEROUS_LINKS",
                "severity": "danger",
                "title_vi": f"Email chứa {link_audit['dangerous_count']} đường link nguy hiểm cao",
                "explanation_vi": link_audit["summary_vi"],
            }
        )
    elif link_audit["suspicious_count"] > 0:
        risk_score += 20

    risk_score = max(0, min(100, risk_score))
    if risk_score >= 61:
        verdict, verdict_label = "dangerous", "Nguy hiểm cao"
        rec = "XÓA NGAY email này! Không bấm bất kỳ liên kết nào và tuyệt đối không mở tệp đính kèm."
    elif risk_score >= 26:
        verdict, verdict_label = "suspicious", "Cần cảnh giác"
        rec = "Không phản hồi email vội — hãy gọi trực tiếp tổng đài chính thức của tổ chức để xác nhận."
    else:
        verdict, verdict_label = "safe", "An toàn"
        rec = "Không thấy dấu hiệu giả mạo header, link độc hại hay tệp đính kèm nguy hiểm trong email này."

    duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "filename": filename,
        "duration_ms": duration_ms,
        "risk_score": risk_score,
        "verdict": verdict,
        "verdict_label": verdict_label,
        "headers": {
            "subject": subject,
            "from_display": display_name,
            "from_email": from_email,
            "from_domain": from_domain,
            "reply_to_domain": reply_domain,
            "return_path_domain": return_domain,
            "date": date_raw,
            "auth": auth_status,
        },
        "findings": findings,
        "link_audit": link_audit,
        "attachments": attachments_audited,
        "recommendation_vi": rec,
    }


def build_demo_eml_sample(sample_id: str) -> tuple[str, bytes]:
    """Tạo 3 mẫu file .eml mô phỏng 100% vô hại để kiểm thử & trình diễn BGK."""
    if sample_id == "fake_bank_eml":
        raw = (
            "From: Vietcombank SmartOTP <cskh@vcb-security-alert.xyz>\r\n"
            "Reply-To: thu-thap@gmail.com\r\n"
            "Return-Path: <bounce@mailer-unknown.top>\r\n"
            "Subject: [KHAN] Tai khoan Vietcombank sap bi khoa - Xac thuc sinh trac hoc ngay\r\n"
            "Date: Wed, 16 Dec 2026 09:00:00 +0700\r\n"
            "Authentication-Results: mx.google.com; spf=fail; dkim=fail; dmarc=fail\r\n"
            "Content-Type: text/html; charset=utf-8\r\n\r\n"
            "<html><body><p>Kinh gui quy khach, vui long bam vao trang chinh thuc: "
            '<a href="https://v1etcombank-xacthuc-otp.xyz/login">https://vietcombank.com.vn/xacthuc</a>'
            "</p></body></html>"
        ).encode("utf-8")
        return "gia_mao_vietcombank.eml", raw

    if sample_id == "fake_tax_attachment_eml":
        from email.message import EmailMessage

        em = EmailMessage()
        em["From"] = "Tong cuc Thue <hoanthue@gdt-refund-2026.top>"
        em["Subject"] = "Thong bao hoan thue TNCN - Mo tep PDF dinh kem"
        em["Authentication-Results"] = "mx.example; spf=softfail; dkim=none; dmarc=fail"
        em.set_content("Vui long mo tep dinh kem de nhan tien hoan thue TNCN ngay hom nay.")
        att_name, att_bytes = build_demo_sample_file("malicious_pdf_js")
        em.add_attachment(att_bytes, maintype="application", subtype="pdf", filename=att_name)
        return "gia_mao_hoan_thue_pdf.eml", em.as_bytes()

    if sample_id == "clean_school_eml":
        raw = (
            "From: Ban To Chuc STEM <stem@hust.edu.vn>\r\n"
            "Return-Path: <stem@hust.edu.vn>\r\n"
            "Subject: Thong bao lich thi STEM THPT 2027\r\n"
            "Date: Wed, 16 Dec 2026 08:30:00 +0700\r\n"
            "Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n\r\n"
            "Chao cac em hoc sinh, xem thong bao tai https://hust.edu.vn/vi/tuyen-sinh/\r\n"
        ).encode("utf-8")
        return "thong_bao_stem_sach.eml", raw

    raise ValueError("Mẫu .eml không tồn tại (chọn: fake_bank_eml, fake_tax_attachment_eml, clean_school_eml).")
