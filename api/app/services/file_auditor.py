"""
Cấp 28 (⭐ LÕI THI) & Cấp 29 (🛡️) — Bộ Kiểm tra Tĩnh Tệp Tải về 100% Trong Bộ Nhớ (Zero-Execution Static File Auditor):
- Tuyệt đối KHÔNG ghi tệp ra đĩa, KHÔNG cài đặt, KHÔNG giải nén ZIP ra ổ cứng, giới hạn cứng <= 12 MB!
- Cấp 28 (⭐): Kiểm tra tĩnh file `.apk` giả VNeID / Tổng cục Thuế / EVN / Ngân hàng:
  * Hỗ trợ đọc cả `AndroidManifest.xml` dạng nhị phân chuẩn **Android AXML** (`0x00030008` String Pool UTF-16LE/UTF-8)
    lẫn XML văn bản bằng Python thuần (0 thư viện C/Rust ngoài!).
  * Phát hiện tổ hợp quyền gián điệp kinh điển chiếm quyền điện thoại & đánh cắp OTP:
    `BIND_ACCESSIBILITY_SERVICE`, `READ_SMS`, `RECEIVE_SMS`, `SYSTEM_ALERT_WINDOW`, `REQUEST_INSTALL_PACKAGES`...
- Cấp 29 (🛡️): Kiểm tra tĩnh tài liệu `.pdf`, `.docx`/`.xlsx`/`.pptx`/`.docm`/`.xlsm`, `.zip`:
  * PDF: bắt `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile` và trích xuất link `/URI`.
  * Office: bắt Macro VBA (`vbaProject.bin`, `macrosheets`), Template Injection (`TargetMode="External"`), DDE Command.
  * ZIP & tên tệp: bắt **ZIP Bomb** (không bung ra đĩa), đuôi giả hai lớp (`.pdf.exe`, `.docx.scr`, `.jpg.bat`),
    tệp thực thi/APK ẩn và đường dẫn `ZipSlip` (`../`).
"""

from __future__ import annotations

import hashlib
import io
import os
import re
import struct
import zipfile
from typing import Any

from app.core.security import defang_url
from app.models.schemas import FileAuditFinding, FileAuditResult

MAX_FILE_AUDIT_BYTES = 12 * 1024 * 1024  # 12 MB an toàn cho Render Free 512 MB RAM

DOUBLE_EXT_RE = re.compile(
    r"\.(pdf|doc|docx|xls|xlsx|ppt|pptx|jpg|jpeg|png|txt|mp4|csv|zip)\."
    r"(exe|scr|bat|cmd|ps1|vbs|vbe|js|jse|hta|msi|lnk|com|pif|reg|dll|apk)$",
    re.IGNORECASE,
)

DANGEROUS_EXEC_EXTS = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".hta", ".msi", ".lnk", ".com", ".pif", ".reg", ".wsf",
}

OFFICE_EXTS = {".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".odt", ".ods"}

# Tổ hợp quyền gián điệp Android (Cấp 28 ⭐)
APK_DANGEROUS_PERMISSIONS: dict[str, tuple[int, str, str]] = {
    "android.permission.BIND_ACCESSIBILITY_SERVICE": (
        45,
        "Quyền Trợ năng (Accessibility Service)",
        "Cho phép app đọc toàn bộ màn hình và TỰ ĐỘNG BẤM thao tác chuyển tiền ngân hàng thay bạn!",
    ),
    "android.permission.READ_SMS": (
        28,
        "Đọc tin nhắn SMS",
        "Có thể đọc lén toàn bộ tin nhắn SMS chứa mã OTP ngân hàng và ví điện tử.",
    ),
    "android.permission.RECEIVE_SMS": (
        28,
        "Chặn bắt tin nhắn SMS đến",
        "Đánh chặn mã OTP ngay khi tin nhắn vừa gửi tới trước khi nạn nhân kịp xem.",
    ),
    "android.permission.SYSTEM_ALERT_WINDOW": (
        26,
        "Vẽ phủ đè lên ứng dụng khác (Overlay)",
        "Thường dùng tạo màn hình đen/giả đè lên app ngân hàng để che giấu thao tác chuyển tiền trộm.",
    ),
    "android.permission.REQUEST_INSTALL_PACKAGES": (
        22,
        "Tự cài đặt ứng dụng ngoài",
        "Cho phép tải và ép cài thêm các gói mã độc APK khác vượt qua Google Play.",
    ),
    "android.permission.SEND_SMS": (
        20,
        "Tự động gửi tin nhắn SMS",
        "Có thể lén gửi SMS kích hoạt dịch vụ hoặc phát tán link lừa đảo cho danh bạ.",
    ),
    "android.permission.RECORD_AUDIO": (
        16,
        "Ghi âm ngầm qua Micro",
        "Nghe lén cuộc gọi và âm thanh xung quanh điện thoại.",
    ),
    "android.permission.READ_CALL_LOG": (
        14,
        "Đọc lịch sử cuộc gọi",
        "Theo dõi lịch sử liên lạc và cuộc gọi xác nhận từ ngân hàng.",
    ),
    "android.permission.CALL_PHONE": (
        14,
        "Tự thực hiện cuộc gọi",
        "Có thể tự gọi chuyển hướng cuộc gọi hoặc khóa SIM.",
    ),
    "android.permission.READ_CONTACTS": (
        12,
        "Đọc toàn bộ danh bạ",
        "Thu thập số điện thoại người thân để kẻ gian tiếp tục lừa đảo dây chuyền.",
    ),
    "android.permission.QUERY_ALL_PACKAGES": (
        12,
        "Quét danh sách app đã cài",
        "Dò tìm điện thoại đang cài app ngân hàng/ví nào để chọn kịch bản tấn công.",
    ),
    "android.permission.RECEIVE_BOOT_COMPLETED": (
        10,
        "Tự chạy ngầm khi khởi động máy",
        "Bám trụ dai dẳng trên điện thoại sau mỗi lần khởi động lại.",
    ),
}

IMPERSONATED_VN_APP_KEYWORDS: dict[str, tuple[str, set[str]]] = {
    "vneid": ("VNeID (Bộ Công an)", {"com.vnid"}),
    "dinhdanh": ("VNeID / Định danh điện tử", {"com.vnid"}),
    "dichvucong": ("Cổng Dịch vụ công Quốc gia", {"vn.gov.dichvucong"}),
    "etax": ("eTax Mobile (Tổng cục Thuế)", {"vn.gov.gdt.etaxmobile", "com.gdt.etaxmobile"}),
    "thue": ("Tổng cục Thuế", {"vn.gov.gdt.etaxmobile"}),
    "evn": ("EVN / Điện lực Việt Nam", {"com.evn.cskh", "vn.evnhanoi.cskh", "vn.evnhcmc.cskh"}),
    "dienluc": ("EVN / Điện lực Việt Nam", {"com.evn.cskh"}),
    "csgt": ("Cục Cảnh sát Giao thông", {"vn.gov.csgt"}),
    "bhxh": ("VssID — Bảo hiểm Xã hội VN", {"com.bhxh.vssid"}),
    "vssid": ("VssID — Bảo hiểm Xã hội VN", {"com.bhxh.vssid"}),
    "vietcombank": ("Vietcombank", {"com.VCB"}),
    "bidv": ("BIDV SmartBanking", {"com.vnpay.bidv"}),
    "mbbank": ("MB Bank", {"com.mbmobile"}),
    "techcombank": ("Techcombank", {"vn.com.techcombank.bb.app"}),
    "agribank": ("Agribank", {"com.vnpay.Agribank3g"}),
}

_URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,300}", re.IGNORECASE)
_PERM_RE = re.compile(r"\bandroid\.permission\.[A-Z0-9_]{3,60}\b")
_PKG_XML_RE = re.compile(r"""\bpackage\s*=\s*["']([a-zA-Z0-9_.-]{3,120})["']""")


def _extract_axml_strings(data: bytes) -> list[str]:
    """
    Trình đọc String Pool nhị phân chuẩn Android AXML (`RES_XML_TYPE = 0x0003`, `RES_STRING_POOL_TYPE = 0x0001`)
    viết 100% bằng Python thuần, an toàn tuyệt đối (chặn đọc tràn bộ đệm).
    """
    if len(data) < 36:
        return []
    chunk_type, header_size = struct.unpack_from("<HH", data, 0)
    if chunk_type != 0x0003 or header_size < 8:
        return []

    pos = header_size
    if pos + 28 > len(data):
        return []

    sp_type, sp_hdr_size, sp_chunk_size, str_count, _style_count, flags, strings_start, _styles_start = (
        struct.unpack_from("<HHIIIIII", data, pos)
    )
    if sp_type != 0x0001 or sp_chunk_size <= 28 or pos + sp_chunk_size > len(data) + 64:
        return []

    is_utf8 = bool(flags & (1 << 8))
    safe_count = min(str_count, 4000)
    offsets_base = pos + sp_hdr_size
    data_base = pos + strings_start
    end_limit = min(len(data), pos + sp_chunk_size)

    strings: list[str] = []
    for idx in range(safe_count):
        off_pos = offsets_base + idx * 4
        if off_pos + 4 > end_limit:
            break
        (rel_off,) = struct.unpack_from("<I", data, off_pos)
        cur = data_base + rel_off
        if cur >= end_limit:
            continue
        try:
            if is_utf8:
                # UTF-8 format: 1-2 bytes char len, 1-2 bytes byte len, raw UTF-8 bytes
                b0 = data[cur]
                cur += 2 if (b0 & 0x80) else 1
                if cur >= end_limit:
                    continue
                b1 = data[cur]
                if b1 & 0x80:
                    if cur + 1 >= end_limit:
                        continue
                    byte_len = ((b1 & 0x7F) << 8) | data[cur + 1]
                    cur += 2
                else:
                    byte_len = b1
                    cur += 1
                if byte_len <= 0 or cur + byte_len > end_limit:
                    continue
                s = data[cur : cur + byte_len].decode("utf-8", errors="ignore")
            else:
                # UTF-16LE format: 1-2 uint16 char len, raw UTF-16LE bytes
                if cur + 2 > end_limit:
                    continue
                (u0,) = struct.unpack_from("<H", data, cur)
                if u0 & 0x8000:
                    if cur + 4 > end_limit:
                        continue
                    (u1,) = struct.unpack_from("<H", data, cur + 2)
                    char_len = ((u0 & 0x7FFF) << 16) | u1
                    cur += 4
                else:
                    char_len = u0
                    cur += 2
                byte_len = char_len * 2
                if byte_len <= 0 or cur + byte_len > end_limit:
                    continue
                s = data[cur : cur + byte_len].decode("utf-16-le", errors="ignore")
            if s:
                strings.append(s)
        except Exception:
            continue
    return strings


def _extract_apk_manifest_info(manifest_bytes: bytes) -> tuple[str | None, list[str], list[str]]:
    """Trả về `(package_name, permissions_list, extracted_urls)` từ AXML nhị phân hoặc XML văn bản."""
    package_name: str | None = None
    perms: list[str] = []
    urls: list[str] = []

    axml_strings = _extract_axml_strings(manifest_bytes)
    if axml_strings:
        for s in axml_strings:
            if s.startswith("android.permission.") and s not in perms:
                perms.append(s)
            elif _URL_RE.search(s):
                for u in _URL_RE.findall(s):
                    if u not in urls:
                        urls.append(u)
            elif (
                package_name is None
                and re.match(r"^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*){1,5}$", s)
                and not s.lower().startswith("android.")
                and not s.lower().startswith("androidx.")
                and not s.lower().startswith("http")
            ):
                package_name = s
    else:
        text = manifest_bytes.decode("utf-8", errors="ignore")
        pkg_m = _PKG_XML_RE.search(text)
        if pkg_m:
            package_name = pkg_m.group(1)
        for p in _PERM_RE.findall(text):
            if p not in perms:
                perms.append(p)
        for u in _URL_RE.findall(text):
            if u not in urls:
                urls.append(u)

    # Bổ sung quét regex ASCII phòng trường hợp manifest có định dạng hỗn hợp
    if not perms:
        ascii_txt = manifest_bytes.decode("latin-1", errors="ignore")
        for p in _PERM_RE.findall(ascii_txt):
            if p not in perms:
                perms.append(p)

    return package_name, perms, urls[:15]


def _check_zip_bomb(zf: zipfile.ZipFile) -> tuple[bool, int, float, int]:
    """Kiểm tra ZIP Bomb chỉ từ header metadata (tuyệt đối KHÔNG giải nén!)."""
    infos = zf.infolist()
    total_uncompressed = sum(max(0, i.file_size) for i in infos)
    total_compressed = max(1, sum(max(0, i.compress_size) for i in infos))
    ratio = total_uncompressed / total_compressed
    is_bomb = (total_uncompressed > 250 * 1024 * 1024) or (
        ratio > 100.0 and total_uncompressed > 5 * 1024 * 1024
    )
    return is_bomb, total_uncompressed, ratio, len(infos)


def _read_zip_member_bounded(zf: zipfile.ZipFile, name: str, max_bytes: int) -> bytes | None:
    """Đọc có giới hạn cứng một entry trong ZIP (không tin vào header `info.file_size` có thể bị giả mạo!)."""
    with zf.open(name, "r") as fp:
        chunk = fp.read(max_bytes + 1)
    if len(chunk) > max_bytes:
        return None
    return chunk


def _audit_apk_bytes(filename: str, raw_bytes: bytes, sha256: str) -> FileAuditResult:
    findings: list[FileAuditFinding] = []
    score = 0
    package_name: str | None = None
    perms: list[str] = []
    dangerous_perms_out: list[dict[str, str]] = []
    extracted_urls: list[str] = []
    entries_count = 0

    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
            is_bomb, total_unc, ratio, entries_count = _check_zip_bomb(zf)
            if is_bomb:
                score = 96
                findings.append(
                    FileAuditFinding(
                        rule_id="APK_ZIP_BOMB",
                        severity="danger",
                        title_vi="Phát hiện cấu trúc nén bất thường (ZIP Bomb trong APK)",
                        explanation_vi=(
                            f"Tệp nén có tỷ lệ bung {ratio:.0f}× ({total_unc // (1024 * 1024)} MB), "
                            "có thể làm treo bộ nhớ thiết bị khi giải nén."
                        ),
                    )
                )
            else:
                names = zf.namelist()
                manifest_name = next((n for n in names if n.lower() == "androidmanifest.xml"), None)
                if manifest_name:
                    m_bytes = _read_zip_member_bounded(zf, manifest_name, 4 * 1024 * 1024)
                    if m_bytes is None:
                        score = max(score, 96)
                        findings.append(
                            FileAuditFinding(
                                rule_id="APK_SPOOFED_MANIFEST_SIZE",
                                severity="danger",
                                title_vi="Phát hiện AndroidManifest.xml bung quá 4 MB (nghi ZIP Bomb giả header!)",
                                explanation_vi="Kích thước giải nén thực tế vượt giới hạn an toàn, đã ngắt đọc để bảo vệ bộ nhớ.",
                            )
                        )
                    else:
                        package_name, perms, raw_urls = _extract_apk_manifest_info(m_bytes)
                        extracted_urls = [defang_url(u) for u in raw_urls[:10]]
                else:
                    score += 35
                    findings.append(
                        FileAuditFinding(
                            rule_id="APK_MISSING_MANIFEST",
                            severity="warning",
                            title_vi="Tệp .apk không chứa AndroidManifest.xml hợp lệ",
                            explanation_vi="Tệp mang đuôi .apk nhưng thiếu cấu trúc khai báo chuẩn của ứng dụng Android.",
                        )
                    )

                # Kiểm tra quyền gián điệp (Cấp 28 ⭐)
                matched_perm_keys: set[str] = set()
                for p in perms:
                    if p in APK_DANGEROUS_PERMISSIONS:
                        pts, label_vi, risk_vi = APK_DANGEROUS_PERMISSIONS[p]
                        score += pts
                        matched_perm_keys.add(p)
                        dangerous_perms_out.append(
                            {"permission": p, "label_vi": label_vi, "risk_vi": risk_vi}
                        )

                has_acc = "android.permission.BIND_ACCESSIBILITY_SERVICE" in matched_perm_keys
                has_sms = bool(
                    {"android.permission.READ_SMS", "android.permission.RECEIVE_SMS"} & matched_perm_keys
                )
                has_overlay = "android.permission.SYSTEM_ALERT_WINDOW" in matched_perm_keys
                has_install = "android.permission.REQUEST_INSTALL_PACKAGES" in matched_perm_keys

                if has_acc and (has_sms or has_overlay):
                    score = max(score, 96)
                    findings.append(
                        FileAuditFinding(
                            rule_id="APK_SPYWARE_LETHAL_COMBO",
                            severity="danger",
                            title_vi="CẢNH BÁO ĐỎ — Tổ hợp quyền GIÁN ĐIỆP CHIẾM QUYỀN ĐIỆN THOẠI (Accessibility + SMS/Overlay)!",
                            explanation_vi=(
                                "Tệp APK xin đồng thời quyền Trợ năng (BIND_ACCESSIBILITY_SERVICE) cùng quyền đọc SMS/OTP "
                                "hoặc vẽ màn hình phủ đè — đây chính xác là chữ ký của mã độc giả mạo VNeID/Thuế/EVN "
                                "chuyên tự động mở app ngân hàng và rút sạch tiền!"
                            ),
                        )
                    )
                elif has_acc:
                    score = max(score, 85)
                    findings.append(
                        FileAuditFinding(
                            rule_id="APK_ACCESSIBILITY_ABUSE",
                            severity="danger",
                            title_vi="Tệp APK đòi quyền Trợ năng (BIND_ACCESSIBILITY_SERVICE) cực kỳ nguy hiểm",
                            explanation_vi=(
                                "Quyền Trợ năng cho phép ứng dụng đọc mọi ký tự bạn gõ (mật khẩu, mã PIN) và tự thao tác bấm trên màn hình."
                            ),
                        )
                    )
                elif has_sms and (has_overlay or has_install):
                    score = max(score, 88)
                    findings.append(
                        FileAuditFinding(
                            rule_id="APK_OTP_STEALER_COMBO",
                            severity="danger",
                            title_vi="Phát hiện tổ hợp quyền đánh cắp mã OTP (SMS + Overlay/Install)",
                            explanation_vi=(
                                "Ứng dụng vừa đòi đọc/chặn tin nhắn SMS chứa OTP vừa xin quyền vẽ phủ màn hình hoặc cài app ngoài."
                            ),
                        )
                    )

                if dangerous_perms_out and not findings:
                    findings.append(
                        FileAuditFinding(
                            rule_id="APK_SENSITIVE_PERMISSIONS",
                            severity="danger" if score >= 60 else "warning",
                            title_vi=f"Phát hiện {len(dangerous_perms_out)} quyền nhạy cảm trong AndroidManifest.xml",
                            explanation_vi=", ".join(d["label_vi"] for d in dangerous_perms_out[:4]),
                        )
                    )

                # Kiểm tra giả mạo ứng dụng cơ quan nhà nước / ngân hàng Việt Nam (khớp ranh giới token với từ khóa ngắn!)
                lower_check = f"{filename.lower()} {(package_name or '').lower()}"
                check_tokens = set(re.split(r"[^a-z0-9]+", lower_check))
                pkg_lower = (package_name or "").lower()
                for kw, (brand_label, official_pkgs) in IMPERSONATED_VN_APP_KEYWORDS.items():
                    matched_kw = (kw in check_tokens) if len(kw) <= 4 else (kw in lower_check)
                    if matched_kw:
                        official_lower = {op.lower() for op in official_pkgs}
                        if pkg_lower not in official_lower:
                            score = max(score + 35, 88 if dangerous_perms_out else 72)
                            findings.append(
                                FileAuditFinding(
                                    rule_id="APK_FAKE_VN_GOV_OR_BANK",
                                    severity="danger",
                                    title_vi=f"Nghi vấn APK giả mạo {brand_label} phát tán ngoài Google Play!",
                                    explanation_vi=(
                                        f"Tên tệp/gói ('{package_name or filename}') mạo danh {brand_label} "
                                        f"(gói chính chủ: {', '.join(sorted(official_pkgs))}). "
                                        "Cơ quan Nhà nước & Ngân hàng KHÔNG BAO GIỜ gửi file .apk qua Zalo/SMS!"
                                    ),
                                )
                            )
                            break

                # Kiểm tra endpoint Telegram/Discord nhúng trong manifest
                for u in extracted_urls:
                    ul = u.lower()
                    if "telegram" in ul or "discord" in ul:
                        score = max(score, 94)
                        findings.append(
                            FileAuditFinding(
                                rule_id="APK_EXFIL_ENDPOINT",
                                severity="danger",
                                title_vi="Phát hiện đường dẫn gửi dữ liệu về Telegram/Discord trong APK!",
                                explanation_vi=f"Tìm thấy địa chỉ thu thập dữ liệu đáng ngờ: {u}",
                            )
                        )
                        break

                if not findings:
                    findings.append(
                        FileAuditFinding(
                            rule_id="APK_CLEAN_STATIC",
                            severity="info",
                            title_vi="Không phát hiện tổ hợp quyền gián điệp trong AndroidManifest.xml",
                            explanation_vi=(
                                f"Đã phân tích tĩnh {len(perms)} quyền khai báo (gói: {package_name or 'không rõ'}). "
                                "Tuy nhiên vẫn nên ưu tiên cài ứng dụng trực tiếp từ Google Play chính thức."
                            ),
                        )
                    )
    except zipfile.BadZipFile:
        score = 68
        findings.append(
            FileAuditFinding(
                rule_id="APK_CORRUPT_ARCHIVE",
                severity="danger",
                title_vi="Tệp mang đuôi .apk nhưng không phải cấu trúc gói Android hợp lệ",
                explanation_vi="Tệp có thể bị làm hỏng hoặc ngụy trang phần mở rộng để đánh lừa người dùng.",
            )
        )

    score = max(0, min(100, score))
    return _finalize_file_result(
        filename=filename,
        file_type="apk",
        size_bytes=len(raw_bytes),
        sha256=sha256,
        risk_score=score,
        apk_package_name=package_name,
        apk_permissions=perms[:40],
        dangerous_permissions=dangerous_perms_out,
        extracted_urls=extracted_urls,
        archive_entries_count=entries_count,
        findings=findings,
    )


def _audit_pdf_bytes(filename: str, raw_bytes: bytes, sha256: str) -> FileAuditResult:
    findings: list[FileAuditFinding] = []
    score = 0
    # Đọc trực tiếp byte dạng latin-1 (an toàn tuyệt đối, không dùng trình phân tích PDF có lỗ hổng)
    text = raw_bytes[: 4 * 1024 * 1024].decode("latin-1", errors="ignore")

    has_js = bool(re.search(r"/JavaScript\b|/JS\b", text))
    has_open_action = bool(re.search(r"/OpenAction\b|/AA\b", text))
    has_launch = bool(re.search(r"/Launch\b", text))
    has_embedded = bool(re.search(r"/EmbeddedFile\b|/RichMedia\b", text))

    # Trích xuất link /URI (...) trong PDF
    uri_matches = re.findall(r"/URI\s*\((https?://[^)\r\n]{4,300})\)", text, flags=re.IGNORECASE)
    extracted_urls = [defang_url(u.strip()) for u in dict.fromkeys(uri_matches)][:12]

    if has_js:
        score += 58
        findings.append(
            FileAuditFinding(
                rule_id="PDF_EMBEDDED_JAVASCRIPT",
                severity="danger",
                title_vi="Cấp 29 — Phát hiện mã JavaScript nhúng ẩn bên trong tệp PDF!",
                explanation_vi=(
                    "Tệp PDF chứa thẻ `/JavaScript` hoặc `/JS` — thường bị kẻ tấn công lợi dụng để thực thi "
                    "mã độc hoặc lừa người dùng khi mở tài liệu."
                ),
            )
        )
    if has_launch:
        score += 55
        findings.append(
            FileAuditFinding(
                rule_id="PDF_LAUNCH_ACTION",
                severity="danger",
                title_vi="Cấp 29 — Tệp PDF chứa lệnh `/Launch` kích hoạt chương trình hệ thống!",
                explanation_vi="Thẻ `/Launch` có thể cố gắng chạy tệp thực thi hoặc lệnh PowerShell/CMD trên máy tính.",
            )
        )
    if has_open_action:
        pts = 32 if (has_js or has_launch) else 22
        score += pts
        findings.append(
            FileAuditFinding(
                rule_id="PDF_AUTO_OPEN_ACTION",
                severity="danger" if (has_js or has_launch) else "warning",
                title_vi="Cấp 29 — Tệp PDF có hành động tự kích hoạt ngay khi mở (`/OpenAction` / `/AA`)",
                explanation_vi=(
                    "Tài liệu thiết lập sự kiện tự động chạy ngay lúc người dùng nhấp mở tệp."
                    + (" Kết hợp cùng JavaScript/Launch nên mức rủi ro rất cao!" if (has_js or has_launch) else "")
                ),
            )
        )
    if has_embedded:
        score += 24
        findings.append(
            FileAuditFinding(
                rule_id="PDF_EMBEDDED_FILE",
                severity="warning",
                title_vi="Tệp PDF có nhúng tệp đính kèm ẩn (`/EmbeddedFile`)",
                explanation_vi="Kẻ gian đôi khi giấu tệp thực thi hoặc tài liệu độc hại bên trong tệp PDF.",
            )
        )

    suspicious_links = [
        u
        for u in uri_matches
        if any(
            k in u.lower()
            for k in (".apk", ".exe", "bit.ly", "tinyurl", "t.me", "telegram", ".xyz", ".top", ".cfd")
        )
    ]
    if suspicious_links:
        score += 28
        findings.append(
            FileAuditFinding(
                rule_id="PDF_SUSPICIOUS_URI",
                severity="danger" if has_open_action or has_js else "warning",
                title_vi=f"Phát hiện {len(suspicious_links)} đường link đáng ngờ nhúng trong PDF",
                explanation_vi=f"Liên kết nhúng: {', '.join(defang_url(u) for u in suspicious_links[:3])}",
            )
        )

    if not findings:
        findings.append(
            FileAuditFinding(
                rule_id="PDF_CLEAN_STATIC",
                severity="info",
                title_vi="Tệp PDF sạch — không chứa JavaScript, /Launch hay hành động tự kích hoạt",
                explanation_vi=(
                    f"Đã kiểm tra tĩnh toàn bộ cấu trúc thẻ PDF ({len(extracted_urls)} liên kết /URI tìm thấy)."
                ),
            )
        )

    return _finalize_file_result(
        filename=filename,
        file_type="pdf",
        size_bytes=len(raw_bytes),
        sha256=sha256,
        risk_score=max(0, min(100, score)),
        extracted_urls=extracted_urls,
        findings=findings,
    )


def _audit_office_bytes(filename: str, raw_bytes: bytes, sha256: str) -> FileAuditResult:
    findings: list[FileAuditFinding] = []
    score = 0
    extracted_urls: list[str] = []
    entries_count = 0

    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
            is_bomb, total_unc, ratio, entries_count = _check_zip_bomb(zf)
            if is_bomb:
                score = 96
                findings.append(
                    FileAuditFinding(
                        rule_id="OFFICE_ZIP_BOMB",
                        severity="danger",
                        title_vi="Phát hiện cấu trúc ZIP Bomb ẩn trong tài liệu Office!",
                        explanation_vi=f"Tỷ lệ nén bất thường {ratio:.0f}× ({total_unc // (1024 * 1024)} MB).",
                    )
                )
            else:
                names = zf.namelist()
                lower_names = [n.lower() for n in names]

                # 1. Phát hiện Macro VBA (`vbaProject.bin` / `xl/macrosheets`)
                macro_hits = [
                    n for n in names if n.lower().endswith("vbaproject.bin") or "macrosheets" in n.lower()
                ]
                if macro_hits:
                    score += 78
                    findings.append(
                        FileAuditFinding(
                            rule_id="OFFICE_VBA_MACRO",
                            severity="danger",
                            title_vi="Cấp 29 — PHÁT HIỆN MACRO VBA ĐỘC HẠI TIỀM ẨN (`vbaProject.bin`)!",
                            explanation_vi=(
                                f"Tài liệu Office chứa mã Macro nhúng ({', '.join(macro_hits[:2])}). "
                                "Tuyệt đối KHÔNG bấm 'Enable Content / Enable Macros' khi mở tệp nhận từ người lạ!"
                            ),
                        )
                    )

                # 2. Phát hiện External Template Injection / Remote OLE (`TargetMode="External"` trong `*.rels`)
                ext_template_hits: list[str] = []
                for n in names:
                    if n.lower().endswith(".rels"):
                        rel_raw = _read_zip_member_bounded(zf, n, 250 * 1024)
                        if rel_raw is not None:
                            rel_txt = rel_raw.decode("utf-8", errors="ignore")
                            for m in re.finditer(
                                r"""<Relationship[^>]+TargetMode\s*=\s*["']External["'][^>]*>""",
                                rel_txt,
                                flags=re.IGNORECASE,
                            ):
                                tag_str = m.group(0)
                                t_m = re.search(r"""Target\s*=\s*["']([^"']+)["']""", tag_str, re.IGNORECASE)
                                if t_m:
                                    tgt = t_m.group(1)
                                    if tgt.lower().startswith(("http://", "https://")):
                                        extracted_urls.append(defang_url(tgt))
                                    if any(
                                        k in tag_str.lower() or k in tgt.lower()
                                        for k in ("attachedtemplate", "oleobject", "ms-msdt", ".dotm", ".hta", ".exe", "file://", "\\\\")
                                    ):
                                        ext_template_hits.append(defang_url(tgt))

                if ext_template_hits:
                    score = max(score + 65, 84)
                    findings.append(
                        FileAuditFinding(
                            rule_id="OFFICE_EXTERNAL_TEMPLATE_INJECTION",
                            severity="danger",
                            title_vi="Cấp 29 — Phát hiện kỹ thuật kéo Template/Mã độc từ xa (External Template Injection)!",
                            explanation_vi=(
                                f"Tài liệu trỏ tải mẫu/đối tượng từ máy chủ ngoài: {', '.join(ext_template_hits[:2])}."
                            ),
                        )
                    )

                # 3. Phát hiện DDE Command Execution (`DDEAUTO`, `powershell`, `cmd.exe` trong XML chính)
                for n in names:
                    if n.lower() in ("word/document.xml", "xl/sharedstrings.xml", "xl/worksheets/sheet1.xml"):
                        xml_raw = _read_zip_member_bounded(zf, n, 512 * 1024)
                        if xml_raw is not None:
                            xml_txt = xml_raw.decode("utf-8", errors="ignore")
                            if re.search(
                                r"\bDDEAUTO\b|\bDDE\b.{0,40}(?:cmd|powershell|mshta)",
                                xml_txt,
                                flags=re.IGNORECASE | re.DOTALL,
                            ):
                                score = max(score + 70, 90)
                                findings.append(
                                    FileAuditFinding(
                                        rule_id="OFFICE_DDE_COMMAND",
                                        severity="danger",
                                        title_vi="Cấp 29 — Phát hiện lệnh thực thi hệ thống DDE/DDEAUTO ẩn trong tài liệu!",
                                        explanation_vi="Tài liệu nhúng trường DDE nhằm tự gọi CMD/PowerShell khi mở.",
                                    )
                                )
                                break

                if any("embedded" in ln and ln.endswith((".exe", ".bat", ".vbs", ".ps1", ".bin")) for ln in lower_names) and not macro_hits:
                    score += 35
                    findings.append(
                        FileAuditFinding(
                            rule_id="OFFICE_EMBEDDED_OBJECT",
                            severity="warning",
                            title_vi="Tài liệu Office chứa đối tượng nhúng đáng ngờ",
                            explanation_vi="Phát hiện tệp nhị phân/đối tượng đính kèm bên trong cấu trúc nén Office.",
                        )
                    )

                if not findings:
                    findings.append(
                        FileAuditFinding(
                            rule_id="OFFICE_CLEAN_STATIC",
                            severity="info",
                            title_vi="Tài liệu Office sạch — không phát hiện Macro VBA, DDE hay Template Injection",
                            explanation_vi=f"Đã kiểm toán tĩnh {entries_count} thành phần XML trong bộ nhớ an toàn.",
                        )
                    )
    except zipfile.BadZipFile:
        score = 55
        findings.append(
            FileAuditFinding(
                rule_id="OFFICE_INVALID_ARCHIVE",
                severity="warning",
                title_vi="Không thể đọc cấu trúc nén chuẩn OpenXML của tệp Office",
                explanation_vi="Tệp có thể bị mã hóa mật khẩu, định dạng cũ hoặc bị đổi đuôi giả mạo.",
            )
        )

    return _finalize_file_result(
        filename=filename,
        file_type="office",
        size_bytes=len(raw_bytes),
        sha256=sha256,
        risk_score=max(0, min(100, score)),
        extracted_urls=list(dict.fromkeys(extracted_urls))[:12],
        archive_entries_count=entries_count,
        findings=findings,
    )


def _audit_zip_bytes(filename: str, raw_bytes: bytes, sha256: str) -> FileAuditResult:
    findings: list[FileAuditFinding] = []
    score = 0
    entries_count = 0

    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
            is_bomb, total_unc, ratio, entries_count = _check_zip_bomb(zf)
            if is_bomb:
                score = 96
                findings.append(
                    FileAuditFinding(
                        rule_id="ZIP_BOMB_DETECTED",
                        severity="danger",
                        title_vi="Cấp 29 — PHÁT HIỆN BOM NÉN (ZIP BOMB) — KHÔNG GIẢI NÉN!",
                        explanation_vi=(
                            f"Tệp ZIP có dung lượng bung dự kiến {total_unc / (1024 * 1024):.1f} MB "
                            f"(tỷ lệ nén {ratio:.0f}×), có thể làm treo máy hoặc đầy ổ cứng ngay khi giải nén!"
                        ),
                    )
                )

            double_ext_members: list[str] = []
            exec_members: list[str] = []
            apk_members: list[str] = []
            zipslip_members: list[str] = []

            for info in zf.infolist():
                member = info.filename
                if ".." in member.replace("\\", "/").split("/"):
                    zipslip_members.append(member)
                base = os.path.basename(member)
                _, ext = os.path.splitext(base.lower())
                if DOUBLE_EXT_RE.search(base):
                    double_ext_members.append(base)
                elif ext in DANGEROUS_EXEC_EXTS:
                    exec_members.append(base)
                elif ext == ".apk":
                    apk_members.append(base)

            if double_ext_members:
                score = max(score, 95)
                findings.append(
                    FileAuditFinding(
                        rule_id="ZIP_DOUBLE_EXTENSION_TROJAN",
                        severity="danger",
                        title_vi=f"Cấp 29 — Phát hiện tệp NGỤY TRANG ĐUÔI GIẢ HAI LỚP trong ZIP ({double_ext_members[0]})!",
                        explanation_vi=(
                            f"Bên trong tệp ZIP chứa tệp giả danh tài liệu nhưng thực chất là mã thực thi: "
                            f"{', '.join(double_ext_members[:3])}."
                        ),
                    )
                )
            if exec_members:
                score = max(score + 65, 82)
                findings.append(
                    FileAuditFinding(
                        rule_id="ZIP_CONTAINS_EXECUTABLE",
                        severity="danger",
                        title_vi=f"Tệp ZIP chứa {len(exec_members)} tệp thực thi/script nguy hiểm ({exec_members[0]})",
                        explanation_vi=(
                            f"Danh sách tệp thực thi bên trong: {', '.join(exec_members[:4])}. "
                            "Kẻ lừa đảo thường nén file .exe/.bat/.vbs/.lnk vào ZIP để né bộ lọc Zalo/Gmail!"
                        ),
                    )
                )
            if apk_members:
                score = max(score + 55, 76)
                findings.append(
                    FileAuditFinding(
                        rule_id="ZIP_CONTAINS_APK",
                        severity="danger",
                        title_vi=f"Tệp ZIP giấu gói cài đặt Android ({apk_members[0]}) bên trong",
                        explanation_vi="Gửi file .apk bọc trong .zip là cách né cảnh báo phổ biến của chiến dịch giả VNeID/Thuế.",
                    )
                )
            if zipslip_members:
                score = max(score, 90)
                findings.append(
                    FileAuditFinding(
                        rule_id="ZIP_SLIP_PATH_TRAVERSAL",
                        severity="danger",
                        title_vi="Phát hiện đường dẫn thoát thư mục (ZipSlip Path Traversal)",
                        explanation_vi=f"Tệp nén chứa đường dẫn độc hại '{zipslip_members[0]}' nhằm ghi đè tệp hệ thống.",
                    )
                )

            if not findings:
                findings.append(
                    FileAuditFinding(
                        rule_id="ZIP_CLEAN_STATIC",
                        severity="info",
                        title_vi=f"Tệp ZIP sạch ({entries_count} mục, tỷ lệ nén {ratio:.1f}×)",
                        explanation_vi="Không phát hiện ZIP Bomb, tệp thực thi ẩn hay đuôi giả hai lớp.",
                    )
                )
    except zipfile.BadZipFile:
        score = 50
        findings.append(
            FileAuditFinding(
                rule_id="ZIP_CORRUPT",
                severity="warning",
                title_vi="Tệp .zip bị lỗi cấu trúc hoặc không phải tệp nén chuẩn",
                explanation_vi="Không thể đọc danh mục tệp bên trong kho lưu trữ.",
            )
        )

    return _finalize_file_result(
        filename=filename,
        file_type="zip",
        size_bytes=len(raw_bytes),
        sha256=sha256,
        risk_score=max(0, min(100, score)),
        archive_entries_count=entries_count,
        findings=findings,
    )


def _finalize_file_result(
    *,
    filename: str,
    file_type: Any,
    size_bytes: int,
    sha256: str,
    risk_score: int,
    findings: list[FileAuditFinding],
    apk_package_name: str | None = None,
    apk_permissions: list[str] | None = None,
    dangerous_permissions: list[dict] | None = None,
    extracted_urls: list[str] | None = None,
    archive_entries_count: int = 0,
) -> FileAuditResult:
    if risk_score >= 61:
        verdict = "dangerous"
        verdict_label = "Nguy hiểm cao"
        summary_vi = (
            findings[0].title_vi
            if findings
            else "Tệp chứa dấu hiệu mã độc hoặc ngụy trang nguy hiểm ở mức cao!"
        )
        recommendation_vi = (
            "TUYỆT ĐỐI KHÔNG MỞ, KHÔNG CÀI ĐẶT và hãy XÓA NGAY tệp này khỏi máy tính/điện thoại! "
            "Không bao giờ cấp quyền Trợ năng (Accessibility) hay bấm 'Enable Macros' cho tệp gửi qua mạng."
        )
    elif risk_score >= 26:
        verdict = "suspicious"
        verdict_label = "Cần cảnh giác"
        summary_vi = (
            findings[0].title_vi
            if findings
            else "Tệp có một số thành phần đáng ngờ cần kiểm tra kỹ nguồn gửi trước khi mở."
        )
        recommendation_vi = (
            "Chỉ mở tệp nếu bạn đã gọi điện xác nhận trực tiếp với người gửi quen biết. "
            "Tuyệt đối không bật Macro hoặc cấp quyền nhạy cảm."
        )
    else:
        verdict = "safe"
        verdict_label = "An toàn (Kiểm tra tĩnh)"
        summary_vi = (
            findings[0].title_vi
            if findings
            else "Kiểm tra tĩnh trong bộ nhớ không phát hiện mã độc, Macro VBA, quyền gián điệp hay bom nén."
        )
        recommendation_vi = (
            "Không thấy dấu hiệu mã độc rõ rệt qua kiểm tra tĩnh. Luôn giữ thói quen cập nhật hệ điều hành "
            "và chỉ cài app từ kho chính thức (Google Play / App Store)."
        )

    return FileAuditResult(
        filename=filename,
        file_type=file_type,
        size_bytes=size_bytes,
        sha256=sha256,
        risk_score=risk_score,
        verdict=verdict,  # type: ignore[arg-type]
        verdict_label=verdict_label,
        summary_vi=summary_vi,
        recommendation_vi=recommendation_vi,
        apk_package_name=apk_package_name,
        apk_permissions=apk_permissions or [],
        dangerous_permissions=dangerous_permissions or [],
        extracted_urls=extracted_urls or [],
        archive_entries_count=archive_entries_count,
        findings=findings,
    )


def audit_uploaded_file_bytes(filename: str, raw_bytes: bytes) -> FileAuditResult:
    """
    Điểm vào chính cho Cấp 28 & Cấp 29 — Kiểm tra tĩnh tệp trong bộ nhớ (<= 12 MB, 0 thực thi).
    """
    safe_name = os.path.basename((filename or "unknown.bin").strip()) or "unknown.bin"
    if len(raw_bytes) > MAX_FILE_AUDIT_BYTES:
        raise ValueError(
            f"Tệp quá lớn ({len(raw_bytes) / (1024 * 1024):.1f} MB). Giới hạn an toàn là 12 MB."
        )

    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    lower_name = safe_name.lower()
    _, ext = os.path.splitext(lower_name)

    # 1. Bắt ngay thủ đoạn Đuôi giả hai lớp (vd: `HoaDon_EVN.pdf.exe`) trên chính tên tệp tải lên!
    if DOUBLE_EXT_RE.search(lower_name):
        return _finalize_file_result(
            filename=safe_name,
            file_type="executable_or_script",
            size_bytes=len(raw_bytes),
            sha256=sha256,
            risk_score=96,
            findings=[
                FileAuditFinding(
                    rule_id="DOUBLE_EXTENSION_MASQUERADE",
                    severity="danger",
                    title_vi=f"Cấp 29 — CẢNH BÁO ĐỎ: Tệp ngụy trang ĐUÔI GIẢ HAI LỚP ('{safe_name}')!",
                    explanation_vi=(
                        "Kẻ gian đặt tên giả tài liệu/ảnh nhưng gắn đuôi thực thi thật ở cuối nhằm lừa Windows "
                        "chạy thẳng mã độc khi bạn nhấp đúp!"
                    ),
                )
            ],
        )

    if ext in DANGEROUS_EXEC_EXTS:
        return _finalize_file_result(
            filename=safe_name,
            file_type="executable_or_script",
            size_bytes=len(raw_bytes),
            sha256=sha256,
            risk_score=84,
            findings=[
                FileAuditFinding(
                    rule_id="DANGEROUS_EXECUTABLE_FILE",
                    severity="danger",
                    title_vi=f"Cấp 29 — Tệp thực thi / mã lệnh hệ thống nguy hiểm ('{ext}')",
                    explanation_vi=(
                        f"Tệp đuôi '{ext}' có thể chạy trực tiếp mã độc chiếm quyền máy tính. "
                        "Không bao giờ chạy tệp thực thi tải từ đường link hoặc tin nhắn lạ!"
                    ),
                )
            ],
        )

    # 2. Định tuyến theo loại tệp & magic bytes
    if ext == ".apk":
        return _audit_apk_bytes(safe_name, raw_bytes, sha256)
    if ext == ".pdf" or raw_bytes[:5] == b"%PDF-":
        return _audit_pdf_bytes(safe_name, raw_bytes, sha256)
    if ext in OFFICE_EXTS:
        return _audit_office_bytes(safe_name, raw_bytes, sha256)
    if ext == ".zip" or raw_bytes[:4] == b"PK\x03\x04":
        return _audit_zip_bytes(safe_name, raw_bytes, sha256)

    return _finalize_file_result(
        filename=safe_name,
        file_type="other",
        size_bytes=len(raw_bytes),
        sha256=sha256,
        risk_score=10,
        findings=[
            FileAuditFinding(
                rule_id="UNSUPPORTED_OR_GENERIC_FILE",
                severity="info",
                title_vi=f"Đã tính dấu vân tay SHA-256 cho tệp '{ext or 'không đuôi'}'",
                explanation_vi=(
                    "Bộ kiểm tra sâu hỗ trợ tốt nhất cho .apk, .pdf, .docx, .xlsx, .pptx và .zip. "
                    "Không phát hiện dấu hiệu giả mạo đuôi thực thi."
                ),
            )
        ],
    )


def _build_synthetic_axml_bytes(strings: list[str]) -> bytes:
    """
    Tạo gói nhị phân Android AXML hợp lệ (UTF-16LE String Pool) 100% vô hại dùng để kiểm chuẩn & demo Cấp 28!
    """
    offsets: list[int] = []
    pool_chunks = bytearray()
    for s in strings:
        offsets.append(len(pool_chunks))
        enc = s.encode("utf-16-le")
        pool_chunks.extend(struct.pack("<H", len(s)))
        pool_chunks.extend(enc)
        pool_chunks.extend(b"\x00\x00")
    while len(pool_chunks) % 4 != 0:
        pool_chunks.append(0)

    sp_hdr_size = 28
    offsets_bytes = b"".join(struct.pack("<I", o) for o in offsets)
    strings_start = sp_hdr_size + len(offsets_bytes)
    sp_chunk_size = strings_start + len(pool_chunks)
    sp_header = struct.pack(
        "<HHIIIIII",
        0x0001,  # RES_STRING_POOL_TYPE
        sp_hdr_size,
        sp_chunk_size,
        len(strings),
        0,  # style_count
        0,  # UTF-16LE flags
        strings_start,
        0,  # styles_start
    )
    total_size = 8 + sp_chunk_size
    xml_header = struct.pack("<HHI", 0x0003, 8, total_size)
    return xml_header + sp_header + offsets_bytes + bytes(pool_chunks)


def build_demo_sample_file(sample_id: str) -> tuple[str, bytes]:
    """
    Sinh các tệp mẫu mô phỏng 100% vô hại trong bộ nhớ để người dùng & Ban Giám khảo kiểm thử trực tiếp Cấp 28–29!
    """
    if sample_id == "fake_vneid_apk":
        buf = io.BytesIO()
        axml = _build_synthetic_axml_bytes(
            [
                "com.vneid.dichvucong.update2026",
                "android.permission.INTERNET",
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.READ_SMS",
                "android.permission.RECEIVE_SMS",
                "android.permission.SYSTEM_ALERT_WINDOW",
                "android.permission.REQUEST_INSTALL_PACKAGES",
                "https://api.telegram.org/bot998877:FAKE_DEMO_TOKEN/sendMessage",
            ]
        )
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("AndroidManifest.xml", axml)
            zf.writestr("classes.dex", b"DEX_SIMULATION_HARMLESS_LAB")
        return "VNeID_CapNhat_Muc2_GiaMao.apk", buf.getvalue()

    if sample_id == "malicious_pdf_js":
        pdf_bytes = (
            b"%PDF-1.7\n"
            b"1 0 obj << /Type /Catalog /OpenAction << /S /JavaScript /JS (app.alert('Demo')) >> >> endobj\n"
            b"2 0 obj << /Type /Annot /A << /S /URI /URI (https://vcb-xacthuc-demo.xyz/tai-ve.apk) >> >> endobj\n"
            b"%%EOF\n"
        )
        return "ThongBao_KhoaTaiKhoan_Demo.pdf", pdf_bytes

    if sample_id == "macro_docx":
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("[Content_Types].xml", "<Types></Types>")
            zf.writestr("word/document.xml", "<w:document><w:body><w:p>Hoa don demo</w:p></w:body></w:document>")
            zf.writestr("word/vbaProject.bin", b"SIMULATED_VBA_MACRO_BINARY_HARMLESS")
        return "BangLuong_Thang12_MacroDemo.docm", buf.getvalue()

    if sample_id == "clean_pdf":
        pdf_bytes = (
            b"%PDF-1.7\n"
            b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
            b"2 0 obj << /Type /Pages /Count 1 >> endobj\n"
            b"%%EOF\n"
        )
        return "TaiLieu_OnTap_STEM_Sach.pdf", pdf_bytes

    raise ValueError(f"Mẫu tệp demo không tồn tại: {sample_id}")
