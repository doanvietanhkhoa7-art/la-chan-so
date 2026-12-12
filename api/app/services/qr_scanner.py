"""
Dịch vụ Quét Mã QR An toàn (Safe QR Shield — Cấp 7):
- Giải mã trực tiếp ảnh chụp mã QR bằng OpenCV (`cv2.QRCodeDetector`) với chuỗi tiền xử lý đa lớp
  (ảnh gốc -> xám -> phóng đại 2x -> cân bằng tương phản CLAHE -> nhị phân hóa Otsu)
- Phân biệt rõ ràng:
  1. Mã QR chứa đường link (`http://`, `https://` hoặc tên miền) => Chạy qua toàn bộ Động cơ 5 Tầng!
  2. Mã thanh toán **VietQR / EMVCo chuẩn ngân hàng Việt Nam** (`000201...A000000727...`) => Xác nhận mã chuyển khoản hợp pháp + đọc tên ngân hàng theo mã BIN NAPAS, cảnh báo nếu kẻ gian tráo bằng QR dẫn ra link web giả!
  3. Mã QR chứa văn bản/SMS/số điện thoại/Wi-Fi => Phân tích an toàn không tự mở!
"""

from __future__ import annotations

import io
import re

import cv2
import numpy as np
from PIL import Image

from app.core.security import InvalidUrlError, UnsafeTargetError, defang_url
from app.models.schemas import QrScanResult

# Danh sách mã BIN NAPAS chuẩn của các ngân hàng phổ biến tại Việt Nam (VietQR EMVCo)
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
    "970454": "BVBank / Timo",
    "546034": "Cake by VPBank",
}

URL_IN_TEXT_RE = re.compile(r"https?://[^\s<>'\"()]+", re.IGNORECASE)
BARE_DOMAIN_RE = re.compile(
    r"^(?:www\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z]{2,})+(?:/[^\s]*)?$",
    re.IGNORECASE,
)


def decode_qr_from_bytes(image_bytes: bytes) -> str | None:
    """Giải mã nội dung QR từ bytes ảnh (PNG/JPG/WebP) với tiền xử lý đa lớp OpenCV."""
    try:
        with Image.open(io.BytesIO(image_bytes)) as pil_img:
            rgb = pil_img.convert("RGB")
            bgr = cv2.cvtColor(np.array(rgb), cv2.COLOR_RGB2BGR)
    except Exception:
        return None

    detectors: list = []
    if hasattr(cv2, "QRCodeDetectorAruco"):
        detectors.append(cv2.QRCodeDetectorAruco())
    detectors.append(cv2.QRCodeDetector())

    # Thử lần lượt các phiên bản tiền xử lý (bao gồm cả ảnh QR mật độ cao VietQR 90+ ký tự)
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    h, w = gray.shape[:2]

    padded = cv2.copyMakeBorder(gray, 48, 48, 48, 48, cv2.BORDER_CONSTANT, value=255)
    candidates: list[np.ndarray] = [
        bgr,
        gray,
        padded,
        cv2.resize(padded, (padded.shape[1] * 2, padded.shape[0] * 2), interpolation=cv2.INTER_NEAREST),
        cv2.GaussianBlur(padded, (3, 3), 0),
    ]
    clahe = cv2.createCLAHE(clipLimit=2.5, tileGridSize=(8, 8))
    candidates.append(clahe.apply(padded))
    _, otsu = cv2.threshold(padded, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    candidates.append(otsu)

    for det in detectors:
        for img in candidates:
            try:
                data, _, _ = det.detectAndDecode(img)
                if data and data.strip():
                    return data.strip()
            except Exception:
                pass
            try:
                ok, decoded_list, _, _ = det.detectAndDecodeMulti(img)
                if ok and decoded_list:
                    for item in decoded_list:
                        if item and str(item).strip():
                            return str(item).strip()
            except Exception:
                continue

    return None


def _detect_vietqr(payload: str) -> tuple[bool, str | None]:
    """Kiểm tra chuẩn thanh toán VietQR / EMVCo (`000201...` + mã tổ chức NAPAS `A000000727`)."""
    compact = payload.strip()
    if not compact.startswith("000201"):
        return False, None
    upper = compact.upper()
    if "A000000727" not in upper and "5802VN" not in upper:
        return False, None
    for bin_code, bank_name in VIETQR_BANK_BINS.items():
        if bin_code in compact:
            return True, bank_name
    return True, "Ngân hàng thuộc hệ thống NAPAS / VietQR"


async def analyze_qr_payload(raw_payload: str, *, deep_scan: bool = False) -> QrScanResult:
    """Phân loại nội dung QR đã giải mã và đẩy đường link qua Động cơ Phòng vệ 5 Tầng."""
    from app.services.scanner import scan_url

    content = (raw_payload or "").strip()
    if not content:
        return QrScanResult(
            decoded=False,
            qr_type="unknown",
            raw_content_safe="",
            warning_vi="Không nhận diện được mã QR trong hình ảnh. Hãy đưa camera gần hơn, đủ sáng và thử lại.",
            recommendation_vi="Chụp ảnh rõ nét chính diện mã QR hoặc tải ảnh gốc từ thư viện.",
            risk_score=0,
            verdict="safe",
        )

    # 1. Kiểm tra chuẩn VietQR thanh toán ngân hàng
    is_vietqr, bank_name = _detect_vietqr(content)
    if is_vietqr:
        return QrScanResult(
            decoded=True,
            qr_type="vietqr_payment",
            raw_content_safe=content[:120] + ("..." if len(content) > 120 else ""),
            vietqr_bank_name=bank_name,
            warning_vi=(
                f"Đây là mã chuyển khoản VietQR chuẩn EMVCo ({bank_name}), KHÔNG dẫn ra trang web lạ."
            ),
            recommendation_vi=(
                "An toàn về mặt liên kết web! Tuy nhiên trước khi xác nhận chuyển tiền trên app ngân hàng, "
                "hãy luôn đối chiếu TÊN NGƯỜI NHẬN khớp với cửa hàng/người bán (tránh mã QR bị kẻ gian dán đè)."
            ),
            risk_score=5,
            verdict="safe",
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
            warning_vi="Mã QR chứa cấu hình tự động kết nối mạng Wi-Fi công cộng.",
            recommendation_vi="Chỉ kết nối Wi-Fi quen thuộc; không đăng nhập ngân hàng trên Wi-Fi công cộng lạ.",
            risk_score=20,
            verdict="safe",
        )

    return QrScanResult(
        decoded=True,
        qr_type="text",
        raw_content_safe=defang_url(content[:260]),
        warning_vi="Mã QR chỉ chứa văn bản thuần (không phải đường link web).",
        recommendation_vi="Đọc kỹ nội dung trước khi làm theo bất kỳ hướng dẫn nào.",
        risk_score=0,
        verdict="safe",
    )


async def scan_qr_image_bytes(image_bytes: bytes, *, deep_scan: bool = False) -> QrScanResult:
    decoded = decode_qr_from_bytes(image_bytes)
    if not decoded:
        return QrScanResult(
            decoded=False,
            qr_type="unknown",
            raw_content_safe="",
            warning_vi="Không tìm thấy mã QR hợp lệ trong ảnh tải lên.",
            recommendation_vi="Hãy thử tải ảnh mã QR rõ nét hơn, không bị mờ hoặc lóa sáng.",
            risk_score=0,
            verdict="safe",
        )
    return await analyze_qr_payload(decoded, deep_scan=deep_scan)
