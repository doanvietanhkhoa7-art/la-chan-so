"""
Cấp 7 & Cấp 35 (⭐ LÕI THI) — Dịch vụ Quét Mã QR An toàn, Giải mã VietQR Chuẩn EMVCo & Phát hiện Mã QR Dán đè:
- Giải mã **nhiều mã QR trên cùng 1 ảnh** (`decode_all_qrs_from_bytes`) bằng OpenCV `detectAndDecodeMulti`
  kết hợp quét phân vùng (trái/phải/trên/dưới/4 góc) → bắt gọn chiêu trò **dán đè mã QR giả lên bảng VietQR của quán**!
- Trình phân tích đệ quy chuẩn **EMVCo Merchant-Presented QR / NAPAS 247 VietQR**:
  * Kiểm tra mã toàn vẹn **CRC-16/CCITT-FALSE** (Tag `63`)
  * Giải mã Tag `38` → NAPAS AID `A000000727` → Mã BIN Ngân hàng (52+ ngân hàng VN) + **Số tài khoản (STK)** + Loại dịch vụ (`QRIBFTTA` / `QRIBFTTC`)
  * Giải mã Tag `54` (**Số tiền VNĐ**), Tag `59` (Tên người nhận), Tag `60` (Tỉnh/TP), Tag `62/08` (**Nội dung chuyển khoản**)
- Tự động đẩy mọi mã QR chứa URL qua Động cơ 5 Tầng AI và báo Đỏ ngay nếu dẫn sang trang web lạ!
"""

from __future__ import annotations

import asyncio
import io
import re

import cv2
import numpy as np
import qrcode
from PIL import Image

# Chống Decompression Bomb (OOM 512MB Render Free)
Image.MAX_IMAGE_PIXELS = 25_000_000

from app.core.security import InvalidUrlError, UnsafeTargetError, defang_url
from app.models.schemas import MultiQrItem, QrScanResult, VietQrEmvcoInfo

# Danh sách 52+ mã BIN NAPAS chuẩn của các ngân hàng & ví điện tử tại Việt Nam (VietQR EMVCo)
VIETQR_BANK_BINS: dict[str, str] = {
    "970436": "Vietcombank",
    "970418": "BIDV",
    "970415": "VietinBank",
    "970405": "Agribank",
    "970422": "MB Bank",
    "970407": "Techcombank",
    "970416": "ACB",
    "970432": "VPBank",
    "970423": "TPBank",
    "970403": "Sacombank",
    "970441": "VIB",
    "970437": "HDBank",
    "970443": "SHB",
    "970426": "MSB",
    "970448": "OCB",
    "970449": "LPBank",
    "970440": "SeABank",
    "970431": "Eximbank",
    "970428": "Nam A Bank",
    "970409": "Bac A Bank",
    "970425": "ABBank",
    "970412": "PVcomBank",
    "970452": "KienlongBank",
    "970427": "VietABank",
    "970419": "NCB",
    "970454": "BVBank / Timo",
    "970400": "Saigonbank",
    "970430": "PGBank",
    "970433": "VietBank",
    "970406": "Vikki / DongA Bank",
    "970438": "BAOVIET Bank",
    "970408": "GPBank",
    "970444": "CBBank / VCBNeo",
    "970414": "MBV / OceanBank",
    "970424": "Shinhan Bank Việt Nam",
    "458761": "HSBC Việt Nam",
    "970410": "Standard Chartered Việt Nam",
    "970458": "UOB Việt Nam",
    "970457": "Woori Bank Việt Nam",
    "970439": "Public Bank Việt Nam",
    "970442": "Hong Leong Bank Việt Nam",
    "970434": "Indovina Bank (IVB)",
    "970421": "VRB (Ngân hàng Việt - Nga)",
    "970446": "Co-opBank",
    "533948": "Citibank Việt Nam",
    "546034": "Cake by VPBank",
    "546035": "Ubank by VPBank",
    "971005": "Viettel Money",
    "971011": "VNPT Money",
    "970462": "Kookmin Bank Hà Nội",
    "970463": "Kookmin Bank TP.HCM",
    "970466": "KEB Hana Bank",
}

SERVICE_CODE_LABELS: dict[str, str] = {
    "QRIBFTTA": "Chuyển khoản nhanh NAPAS 24/7 tới Số tài khoản",
    "QRIBFTTC": "Chuyển khoản nhanh NAPAS 24/7 tới Số thẻ",
    "QRPUSH": "Thanh toán đơn hàng QR Pay",
}

URL_IN_TEXT_RE = re.compile(r"https?://[^\s<>'\"()]+", re.IGNORECASE)
BARE_DOMAIN_RE = re.compile(
    r"^(?:www\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z]{2,})+(?:/[^\s]*)?$",
    re.IGNORECASE,
)


def compute_emvco_crc16(payload_without_crc: str) -> str:
    """Tính mã kiểm tra toàn vẹn CRC-16/CCITT-FALSE chuẩn EMVCo (poly=0x1021, init=0xFFFF)."""
    crc = 0xFFFF
    for byte in payload_without_crc.encode("utf-8"):
        crc ^= byte << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return f"{crc:04X}"


def _tlv_pack(tag: str, value: str) -> str:
    return f"{tag}{len(value):02d}{value}"


def build_valid_vietqr_emvco(
    *,
    bank_bin: str = "970436",
    account_number: str = "1023456789",
    amount_vnd: str = "",
    merchant_name: str = "",
    merchant_city: str = "",
    purpose: str = "",
    service_code: str = "QRIBFTTA",
) -> str:
    """Tạo chuỗi VietQR EMVCo chuẩn NAPAS 24/7 có CRC-16 hợp lệ (phục vụ Demo & Kiểm thử)."""
    beneficiary = _tlv_pack("00", bank_bin) + _tlv_pack("01", account_number)
    tag38 = _tlv_pack("00", "A000000727") + _tlv_pack("01", beneficiary) + _tlv_pack("02", service_code)
    parts = [
        _tlv_pack("00", "01"),
        _tlv_pack("01", "12" if amount_vnd else "11"),
        _tlv_pack("38", tag38),
        _tlv_pack("53", "704"),
    ]
    if amount_vnd:
        parts.append(_tlv_pack("54", str(amount_vnd)))
    parts.append(_tlv_pack("58", "VN"))
    if merchant_name:
        parts.append(_tlv_pack("59", merchant_name[:25]))
    if merchant_city:
        parts.append(_tlv_pack("60", merchant_city[:15]))
    if purpose:
        parts.append(_tlv_pack("62", _tlv_pack("08", purpose[:50])))
    body = "".join(parts) + "6304"
    return body + compute_emvco_crc16(body)


def parse_tlv_fields(raw: str) -> dict[str, str]:
    """Phân tích cấu trúc TLV EMVCo (`TT` + `LL` + `VALUE`) an toàn."""
    out: dict[str, str] = {}
    i = 0
    n = len(raw)
    while i + 4 <= n:
        tag = raw[i : i + 2]
        len_str = raw[i + 2 : i + 4]
        if not (tag.isdigit() and len_str.isdigit()):
            break
        val_len = int(len_str)
        start = i + 4
        end = start + val_len
        if end > n:
            break
        out[tag] = raw[start:end]
        i = end
    return out


def _format_vnd(amount_str: str | None) -> str | None:
    if not amount_str:
        return None
    cleaned = amount_str.strip()
    try:
        num = float(cleaned)
        if num == int(num):
            return f"{int(num):,}".replace(",", ".") + " VNĐ"
        int_part, dec_part = f"{num:,.2f}".split(".")
        return f"{int_part.replace(',', '.')},{dec_part} VNĐ"
    except ValueError:
        return cleaned


def parse_emvco_vietqr(payload: str) -> VietQrEmvcoInfo | None:
    """
    Cấp 35 — Phân tích đệ quy chuỗi VietQR chuẩn EMVCo / NAPAS 247:
    Trả về Ngân hàng, Số tài khoản (STK), Số tiền (VNĐ), Tên người nhận, Nội dung CK & kiểm tra CRC-16!
    """
    compact = (payload or "").strip()
    if not compact.startswith("000201"):
        return None
    upper = compact.upper()
    if "A000000727" not in upper and "5802VN" not in upper:
        return None

    top = parse_tlv_fields(compact)
    bank_bin: str | None = None
    bank_name: str | None = None
    account_number: str | None = None
    service_code: str | None = None

    # Phân tích đệ quy Tag 38 (NAPAS VietQR)
    tag38 = top.get("38", "")
    if tag38:
        sub38 = parse_tlv_fields(tag38)
        service_code = sub38.get("02")
        sub01 = sub38.get("01", "")
        if sub01:
            nested = parse_tlv_fields(sub01)
            if nested.get("00"):
                bank_bin = nested.get("00")
            if nested.get("01"):
                account_number = nested.get("01")

    # Fallback tìm BIN nếu chuỗi rút gọn / không chuẩn nested đầy đủ
    if not bank_bin:
        for b_code in VIETQR_BANK_BINS:
            if b_code in compact:
                bank_bin = b_code
                break

    if bank_bin:
        bank_name = VIETQR_BANK_BINS.get(bank_bin, f"Ngân hàng NAPAS (BIN {bank_bin})")
    else:
        bank_name = "Ngân hàng thuộc hệ thống NAPAS / VietQR"

    # Kiểm tra CRC-16 (Tag 63 nằm ở cuối chuỗi)
    crc_valid: bool | None = None
    if "63" in top and len(top["63"]) == 4 and compact.endswith(f"6304{top['63']}"):
        expected_crc = compute_emvco_crc16(compact[:-4])
        crc_valid = expected_crc.upper() == top["63"].upper()

    # Tag 62 (Additional Data -> Sub-tag 08: Purpose / Nội dung chuyển khoản)
    purpose_vi: str | None = None
    if "62" in top:
        sub62 = parse_tlv_fields(top["62"])
        purpose_vi = sub62.get("08") or sub62.get("01") or None

    amount_vnd = top.get("54")
    return VietQrEmvcoInfo(
        is_valid_emvco=True,
        crc_valid=crc_valid,
        bank_bin=bank_bin,
        bank_name=bank_name,
        account_number=account_number,
        service_code=service_code,
        service_label_vi=SERVICE_CODE_LABELS.get(service_code or "", "Chuyển khoản chuẩn VietQR / NAPAS"),
        amount_vnd=amount_vnd,
        amount_formatted_vi=_format_vnd(amount_vnd),
        currency_code=top.get("53"),
        merchant_name=top.get("59"),
        merchant_city=top.get("60"),
        purpose_vi=purpose_vi,
    )


def _decode_single_or_multi_on_mat(detectors: list, img: np.ndarray, found: list[str]) -> None:
    for det in detectors:
        try:
            ok, decoded_list, _, _ = det.detectAndDecodeMulti(img)
            if ok and decoded_list:
                for item in decoded_list:
                    s = str(item or "").strip()
                    if s and s not in found:
                        found.append(s)
        except Exception:
            pass
        try:
            data, _, _ = det.detectAndDecode(img)
            s = str(data or "").strip()
            if s and s not in found:
                found.append(s)
        except Exception:
            pass


def decode_all_qrs_from_bytes(image_bytes: bytes) -> list[str]:
    """
    Cấp 35 — Giải mã TẤT CẢ mã QR có trong 1 ảnh (kể cả khi kẻ gian dán đè 2 mã cạnh/chồng nhau!).
    Tối ưu RAM Render Free 512 MB: chặn ảnh > 25 MP, thu nhỏ <= 1800px và quét tuần tự từng biến thể.
    """
    try:
        with Image.open(io.BytesIO(image_bytes)) as pil_img:
            if max(pil_img.size) > 1800:
                pil_img.thumbnail((1800, 1800), Image.Resampling.LANCZOS)
            rgb = pil_img.convert("RGB")
            bgr = cv2.cvtColor(np.array(rgb), cv2.COLOR_RGB2BGR)
    except Exception:
        return []

    detectors: list = []
    if hasattr(cv2, "QRCodeDetectorAruco"):
        detectors.append(cv2.QRCodeDetectorAruco())
    detectors.append(cv2.QRCodeDetector())

    found: list[str] = []

    # 1. Quét tuần tự từng phiên bản tiền xử lý (tránh giữ 6 ma trận lớn cùng lúc trong RAM!)
    _decode_single_or_multi_on_mat(detectors, bgr, found)
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    del bgr
    _decode_single_or_multi_on_mat(detectors, gray, found)

    h, w = gray.shape[:2]
    padded = cv2.copyMakeBorder(gray, 48, 48, 48, 48, cv2.BORDER_CONSTANT, value=255)
    _decode_single_or_multi_on_mat(detectors, padded, found)

    if max(h, w) <= 1000:
        scaled = cv2.resize(padded, (padded.shape[1] * 2, padded.shape[0] * 2), interpolation=cv2.INTER_NEAREST)
        _decode_single_or_multi_on_mat(detectors, scaled, found)
        del scaled

    clahe = cv2.createCLAHE(clipLimit=2.5, tileGridSize=(8, 8))
    clahe_img = clahe.apply(padded)
    _decode_single_or_multi_on_mat(detectors, clahe_img, found)
    del clahe_img

    _, otsu = cv2.threshold(padded, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    _decode_single_or_multi_on_mat(detectors, otsu, found)
    del otsu, padded

    # 2. Quét phân vùng nửa ảnh (trái/phải & trên/dưới) để chắc chắn không bỏ sót mã QR thứ 2 bị dán đè!
    if h >= 120 and w >= 120 and len(found) < 4:
        mid_x, mid_y = w // 2, h // 2
        pad_x, pad_y = int(w * 0.08), int(h * 0.08)
        regions = (
            gray[:, : min(w, mid_x + pad_x)],          # Nửa trái
            gray[:, max(0, mid_x - pad_x) :],          # Nửa phải
            gray[: min(h, mid_y + pad_y), :],          # Nửa trên
            gray[max(0, mid_y - pad_y) :, :],          # Nửa dưới
        )
        for reg in regions:
            reg_pad = cv2.copyMakeBorder(reg, 32, 32, 32, 32, cv2.BORDER_CONSTANT, value=255)
            _decode_single_or_multi_on_mat(detectors, reg_pad, found)

    return found


def decode_qr_from_bytes(image_bytes: bytes) -> str | None:
    """Giải mã nội dung QR đầu tiên từ bytes ảnh (tương thích ngược Cấp 7)."""
    items = decode_all_qrs_from_bytes(image_bytes)
    return items[0] if items else None


def _detect_vietqr(payload: str) -> tuple[bool, str | None]:
    info = parse_emvco_vietqr(payload)
    if info and info.is_valid_emvco:
        return True, info.bank_name
    return False, None


async def analyze_qr_payload(raw_payload: str, *, deep_scan: bool = False) -> QrScanResult:
    """Phân loại nội dung QR đã giải mã (EMVCo VietQR đầy đủ vs URL qua Động cơ 5 Tầng)."""
    from app.services.scanner import scan_url

    content = (raw_payload or "").strip()
    if not content:
        return QrScanResult(
            decoded=False,
            qr_type="unknown",
            raw_content_safe="",
            qr_count=0,
            warning_vi="Không nhận diện được mã QR trong hình ảnh. Hãy đưa camera gần hơn, đủ sáng và thử lại.",
            recommendation_vi="Chụp ảnh rõ nét chính diện mã QR hoặc tải ảnh gốc từ thư viện.",
            risk_score=0,
            verdict="safe",
        )

    # 1. Kiểm tra chuẩn VietQR thanh toán ngân hàng (EMVCo đầy đủ — Cấp 35 ⭐)
    vietqr_info = parse_emvco_vietqr(content)
    if vietqr_info and vietqr_info.is_valid_emvco:
        detail_bits = [f"Ngân hàng: {vietqr_info.bank_name}"]
        if vietqr_info.account_number:
            detail_bits.append(f"STK: {vietqr_info.account_number}")
        if vietqr_info.amount_formatted_vi:
            detail_bits.append(f"Số tiền: {vietqr_info.amount_formatted_vi}")
        if vietqr_info.merchant_name:
            detail_bits.append(f"Người nhận: {vietqr_info.merchant_name}")
        if vietqr_info.purpose_vi:
            detail_bits.append(f"Nội dung: {vietqr_info.purpose_vi}")

        crc_bad = vietqr_info.crc_valid is False
        risk = 38 if crc_bad else 5
        verdict = "suspicious" if crc_bad else "safe"
        warn = (
            f"CẦN CẢNH GIÁC — Mã VietQR ({' · '.join(detail_bits)}) có mã toàn vẹn CRC-16 KHÔNG KHỚP (nghi bị chỉnh sửa)!"
            if crc_bad
            else f"Mã chuyển khoản VietQR chuẩn EMVCo ({' · '.join(detail_bits)}), KHÔNG dẫn ra trang web lạ."
        )
        return QrScanResult(
            decoded=True,
            qr_type="vietqr_payment",
            raw_content_safe=content[:140] + ("..." if len(content) > 140 else ""),
            vietqr_bank_name=vietqr_info.bank_name,
            vietqr_details=vietqr_info,
            qr_count=1,
            warning_vi=warn,
            recommendation_vi=(
                "An toàn về liên kết web! Trước khi xác nhận chuyển tiền trên app ngân hàng, "
                "hãy luôn đối chiếu TÊN NGƯỜI NHẬN & SỐ TÀI KHOẢN với chủ cửa hàng (tránh mã QR bị dán đè)."
            ),
            risk_score=risk,
            verdict=verdict,  # type: ignore[arg-type]
        )

    # 2. Kiểm tra QR chứa URL trực tiếp hoặc URL ẩn trong văn bản
    extracted_url: str | None = None
    m_url = URL_IN_TEXT_RE.search(content)
    if m_url:
        extracted_url = m_url.group(0).rstrip(".,;)")
    elif BARE_DOMAIN_RE.match(content):
        extracted_url = f"https://{content}"

    if extracted_url:
        try:
            scan_res = await scan_url(extracted_url, deep_scan=deep_scan)
            if scan_res.verdict == "dangerous":
                warn = (
                    f"CẢNH BÁO ĐỎ — MÃ QR DẪN TỚI TRANG NGUY HIỂM ({scan_res.risk_score}/100): "
                    f"{scan_res.summary_vi}"
                )
            elif scan_res.verdict == "suspicious":
                warn = (
                    f"CẦN CẢNH GIÁC — Mã QR dẫn tới địa chỉ đáng ngờ ({scan_res.risk_score}/100): "
                    f"{scan_res.summary_vi}"
                )
            else:
                warn = f"Mã QR dẫn tới đường link an toàn ({scan_res.risk_score}/100): {scan_res.defanged_final_url}"

            return QrScanResult(
                decoded=True,
                qr_type="url",
                raw_content_safe=defang_url(content[:240]),
                extracted_url_defanged=scan_res.defanged_final_url,
                qr_count=1,
                warning_vi=warn,
                recommendation_vi=scan_res.recommendation_vi,
                risk_score=scan_res.risk_score,
                verdict=scan_res.verdict,
                url_scan_result=scan_res,
            )
        except UnsafeTargetError as exc:
            return QrScanResult(
                decoded=True,
                qr_type="url",
                raw_content_safe=defang_url(content[:240]),
                extracted_url_defanged=defang_url(extracted_url),
                qr_count=1,
                warning_vi=f"CẢNH BÁO ĐỎ — Mã QR trỏ tới địa chỉ mạng nội bộ nguy hiểm (SSRF): {exc}",
                recommendation_vi="Tuyệt đối không mở mã QR này!",
                risk_score=95,
                verdict="dangerous",
            )
        except InvalidUrlError:
            pass

    # 3. Kiểm tra QR chứa số điện thoại / SMS / Wi-Fi
    low = content.lower()
    if low.startswith(("tel:", "sms:", "smsto:")):
        return QrScanResult(
            decoded=True,
            qr_type="phone_or_sms",
            raw_content_safe=content[:200],
            qr_count=1,
            warning_vi="Mã QR chứa lệnh tự động gọi điện hoặc gửi tin nhắn SMS — cảnh giác đầu số thu phí/lừa đảo!",
            recommendation_vi="Kiểm tra kỹ số điện thoại và nội dung SMS trước khi bấm gửi.",
            risk_score=35,
            verdict="suspicious",
        )
    if low.startswith("wifi:"):
        return QrScanResult(
            decoded=True,
            qr_type="wifi",
            raw_content_safe=content[:200],
            qr_count=1,
            warning_vi="Mã QR chứa cấu hình tự động kết nối mạng Wi-Fi công cộng.",
            recommendation_vi="Chỉ kết nối Wi-Fi quen thuộc; không đăng nhập ngân hàng trên Wi-Fi công cộng lạ.",
            risk_score=20,
            verdict="safe",
        )

    return QrScanResult(
        decoded=True,
        qr_type="text",
        raw_content_safe=defang_url(content[:260]),
        qr_count=1,
        warning_vi="Mã QR chỉ chứa văn bản thuần (không phải đường link web).",
        recommendation_vi="Đọc kỹ nội dung trước khi làm theo bất kỳ hướng dẫn nào.",
        risk_score=0,
        verdict="safe",
    )


async def scan_qr_image_bytes(image_bytes: bytes, *, deep_scan: bool = False) -> QrScanResult:
    """
    Cấp 35 — Giải mã 1 hoặc NHIỀU mã QR trên cùng 1 ảnh, tự động cảnh báo hành vi DÁN ĐÈ MÃ QR!
    """
    decoded_list = await asyncio.to_thread(decode_all_qrs_from_bytes, image_bytes)
    if not decoded_list:
        return QrScanResult(
            decoded=False,
            qr_type="unknown",
            raw_content_safe="",
            qr_count=0,
            warning_vi="Không tìm thấy mã QR hợp lệ trong ảnh tải lên.",
            recommendation_vi="Hãy thử tải ảnh mã QR rõ nét hơn, không bị mờ hoặc lóa sáng.",
            risk_score=0,
            verdict="safe",
        )

    if len(decoded_list) == 1:
        return await analyze_qr_payload(decoded_list[0], deep_scan=deep_scan)

    # Phát hiện >= 2 mã QR trên cùng 1 ảnh → Phân tích từng mã & kích hoạt cảnh báo Dán đè (Overlay Tampering)!
    sub_results: list[QrScanResult] = []
    multi_items: list[MultiQrItem] = []
    for idx, payload in enumerate(decoded_list[:6], start=1):
        sub = await analyze_qr_payload(payload, deep_scan=deep_scan)
        sub_results.append(sub)
        multi_items.append(
            MultiQrItem(
                index=idx,
                qr_type=sub.qr_type,
                raw_content_safe=sub.raw_content_safe,
                risk_score=sub.risk_score,
                verdict=sub.verdict,
                summary_vi=sub.warning_vi,
                vietqr_info=sub.vietqr_details,
                extracted_url_defanged=sub.extracted_url_defanged,
            )
        )

    has_dangerous_qr = any(r.verdict == "dangerous" for r in sub_results)
    has_suspicious_url = any(r.qr_type == "url" and r.verdict != "safe" for r in sub_results)
    vietqr_accounts = {
        (r.vietqr_details.bank_bin, r.vietqr_details.account_number)
        for r in sub_results
        if r.vietqr_details and r.vietqr_details.account_number
    }

    primary = max(sub_results, key=lambda r: r.risk_score)
    if has_dangerous_qr or has_suspicious_url:
        risk = max(92, primary.risk_score)
        verdict = "dangerous"
        warn = (
            f"🚨 PHÁT HIỆN NGHI VẤN DÁN ĐÈ MÃ QR ({len(multi_items)} mã trên cùng 1 ảnh)! "
            f"Có ít nhất 1 mã QR dẫn tới trang web độc hại/lừa đảo ({primary.extracted_url_defanged or primary.raw_content_safe})."
        )
        rec = (
            "TUYỆT ĐỐI KHÔNG QUÉT VÀ KHÔNG CHUYỂN TIỀN! Báo ngay cho chủ cửa hàng kiểm tra bảng mã QR bị kẻ gian dán đè."
        )
    elif len(vietqr_accounts) >= 2:
        risk = 86
        verdict = "dangerous"
        warn = (
            f"🚨 CẢNH BÁO TRÁO MÃ VIETQR (DÁN ĐÈ)! Phát hiện {len(multi_items)} mã chuyển khoản trên cùng ảnh "
            f"trỏ tới {len(vietqr_accounts)} SỐ TÀI KHOẢN KHÁC NHAU!"
        )
        rec = "Dừng chuyển khoản ngay và hỏi trực tiếp chủ quán xác nhận đúng số tài khoản ngân hàng!"
    else:
        risk = max(55, primary.risk_score)
        verdict = "suspicious"
        warn = (
            f"⚠️ PHÁT HIỆN {len(multi_items)} MÃ QR TRÊN CÙNG 1 ẢNH — hãy kiểm tra kỹ từng mã bên dưới để tránh mã bị dán đè."
        )
        rec = "Chụp riêng từng mã QR và xác minh trực tiếp với người nhận trước khi thao tác."

    return QrScanResult(
        decoded=True,
        qr_type=primary.qr_type,
        raw_content_safe=primary.raw_content_safe,
        extracted_url_defanged=primary.extracted_url_defanged,
        vietqr_bank_name=primary.vietqr_bank_name,
        vietqr_details=primary.vietqr_details,
        qr_count=len(multi_items),
        overlay_tampering_suspected=True,
        multi_qr_items=multi_items,
        warning_vi=warn,
        recommendation_vi=rec,
        risk_score=risk,
        verdict=verdict,  # type: ignore[arg-type]
        url_scan_result=primary.url_scan_result,
    )


def build_demo_multi_qr_overlay_image() -> bytes:
    """Sinh ảnh PNG mô phỏng 100% vô hại có 2 mã QR (1 VietQR thật + 1 QR link giả mạo dán đè bên cạnh)."""
    vietqr_str = build_valid_vietqr_emvco(
        bank_bin="970436",
        account_number="1023456789",
        amount_vnd="150000",
        merchant_name="QUAN PHO HA NOI",
        purpose="Thanh toan hoa don",
    )
    phish_url = "https://v1etcombank-xacthuc-otp.xyz/nhan-hoan-tien"

    img1 = qrcode.make(vietqr_str, box_size=6, border=4).convert("RGB")
    img2 = qrcode.make(phish_url, box_size=6, border=4).convert("RGB")
    h = max(img1.height, img2.height) + 40
    w = img1.width + img2.width + 60
    canvas = Image.new("RGB", (w, h), "white")
    canvas.paste(img1, (20, 20))
    canvas.paste(img2, (img1.width + 40, 20))
    buf = io.BytesIO()
    canvas.save(buf, format="PNG")
    return buf.getvalue()
