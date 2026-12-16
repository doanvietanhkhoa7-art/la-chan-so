"""
Cấp 36 (➕) — Phân tích Dấu hiệu Ảnh Chỉnh sửa (CHỈ MANG TÍNH THAM KHẢO):
- Kiểm tra siêu dữ liệu an toàn trong bộ nhớ (EXIF Software, PNG Text Chunks, ngày tạo vs ngày chỉnh sửa,
  thông số nén & tỷ lệ khung hình) cho ảnh công văn, thẻ ngành hoặc bill chuyển khoản.
- NGUYÊN TẮC BẮT BUỘC (KPI Cấp 36):
  * TUYỆT ĐỐI KHÔNG BAO GIỜ khẳng định ảnh là "THẬT 100%" hay "GIẢ 100%" (vì ảnh gửi qua Zalo/Facebook
    thường bị nén lại và xóa EXIF).
  * Luôn gắn tuyên bố "CHỈ MANG TÍNH THAM KHẢO" kèm hướng dẫn kiểm chứng qua kênh chính thức!
"""

from __future__ import annotations

import io
from typing import Any

from PIL import ExifTags, Image

Image.MAX_IMAGE_PIXELS = 25_000_000

EDITING_SOFTWARE_SIGS: tuple[tuple[str, str], ...] = (
    ("photoshop", "Adobe Photoshop"),
    ("canva", "Canva"),
    ("picsart", "PicsArt"),
    ("gimp", "GIMP"),
    ("figma", "Figma"),
    ("photopea", "Photopea"),
    ("lightroom", "Adobe Lightroom"),
    ("snapseed", "Snapseed"),
    ("meitu", "Meitu"),
    ("capcut", "CapCut"),
    ("inshot", "InShot"),
    ("affinity", "Affinity Photo"),
    ("paint.net", "Paint.NET"),
    ("corel", "CorelDRAW / PaintShop"),
    ("illustrator", "Adobe Illustrator"),
    ("pixlr", "Pixlr"),
)

MANDATORY_DISCLAIMER_VI = (
    "CHỈ MANG TÍNH THAM KHẢO — Phân tích siêu dữ liệu ảnh KHÔNG thể khẳng định chắc chắn ảnh là thật hay giả "
    "(ảnh gửi qua Zalo, Messenger, Telegram thường tự động nén lại và xóa thông tin gốc). "
    "Hãy luôn đối chiếu trực tiếp qua kênh chính thức trước khi chuyển tiền hoặc làm theo yêu cầu!"
)

VERIFICATION_GUIDES: dict[str, list[str]] = {
    "bill_chuyen_khoan": [
        "Mở trực tiếp ứng dụng ngân hàng của bạn để kiểm tra BIẾN ĐỘNG SỐ DƯ thực tế — không bao giờ giao hàng chỉ vì nhìn thấy ảnh chụp màn hình chuyển khoản!",
        "Nếu đối phương nói 'chuyển liên ngân hàng bị nghẽn', hãy chờ tiền thực sự về tài khoản mới xác nhận giao dịch.",
        "Kiểm tra mã giao dịch / số tham chiếu trong lịch sử sao kê chính thức của ngân hàng.",
    ],
    "cong_van_the_nganh": [
        "Cơ quan Công an, Viện kiểm sát, Tòa án KHÔNG làm việc, KHÔNG gửi lệnh bắt hay thẻ ngành qua Zalo/Facebook.",
        "Gọi trực tiếp số điện thoại công khai của Công an xã/phường nơi cư trú hoặc tra cứu cổng thông tin đuôi .gov.vn.",
        "Tuyệt đối không chuyển tiền 'tạm giữ để xác minh' và không cài tệp .apk từ người lạ.",
    ],
    "anh_khac": [
        "Kiểm tra lại nguồn gửi bằng cách gọi điện thoại thường (không gọi qua tài khoản mạng xã hội nghi bị chiếm quyền).",
        "Nếu ảnh chứa đường link hoặc mã QR, hãy dùng tính năng Quét QR / Kiểm tra Link 5 Tầng của Lá Chắn Số.",
    ],
}


def inspect_image_editing_signals(
    image_bytes: bytes,
    *,
    doc_type: str = "bill_chuyen_khoan",
) -> dict[str, Any]:
    """
    Soi dấu hiệu siêu dữ liệu chỉnh sửa ảnh (100% trong RAM, chỉ mang tính tham khảo).
    Tuyệt đối không trả kết luận khẳng định 'thật' hay 'giả'.
    """
    clean_doc_type = doc_type if doc_type in VERIFICATION_GUIDES else "anh_khac"
    signals: list[dict[str, str]] = []
    metadata_summary: dict[str, str] = {}
    software_detected: list[str] = []

    try:
        with Image.open(io.BytesIO(image_bytes)) as img:
            fmt = str(img.format or "UNKNOWN").upper()
            width, height = img.size
            metadata_summary["format"] = fmt
            metadata_summary["resolution"] = f"{width} × {height} px"
            metadata_summary["color_mode"] = str(img.mode)

            # 1. Thu thập chuỗi văn bản từ EXIF & PNG info chunks
            raw_meta_values: list[str] = []
            exif_dict: dict[str, str] = {}
            try:
                exif_raw = img.getexif()
                if exif_raw:
                    for tag_id, val in exif_raw.items():
                        tag_name = str(ExifTags.TAGS.get(tag_id, tag_id))
                        val_str = str(val).strip()[:160]
                        if val_str:
                            exif_dict[tag_name] = val_str
                            raw_meta_values.append(f"{tag_name}:{val_str}")
            except Exception:
                pass

            for k, v in (img.info or {}).items():
                if isinstance(v, (str, bytes)):
                    txt = v.decode("utf-8", errors="ignore") if isinstance(v, bytes) else v
                    txt = txt.strip()[:200]
                    if txt and k.lower() not in ("icc_profile", "exif"):
                        metadata_summary[f"info_{k}"] = txt[:80]
                        raw_meta_values.append(f"{k}:{txt}")

            combined_meta_l = " ".join(raw_meta_values).lower()

            # 2. Phát hiện dấu vết phần mềm chỉnh sửa ảnh (Photoshop, Canva, PicsArt, GIMP...)
            for sig_key, sig_label in EDITING_SOFTWARE_SIGS:
                if sig_key in combined_meta_l and sig_label not in software_detected:
                    software_detected.append(sig_label)

            if software_detected:
                metadata_summary["software_detected"] = ", ".join(software_detected)
                signals.append(
                    {
                        "code": "EDITING_SOFTWARE_METADATA",
                        "severity": "warning",
                        "title_vi": f"Dấu vết phần mềm chỉnh sửa/thiết kế trong siêu dữ liệu: {', '.join(software_detected)}",
                        "detail_vi": (
                            "Tệp ảnh có lưu tên công cụ chỉnh sửa đồ họa trong phần siêu dữ liệu. "
                            "Lưu ý: ảnh chụp màn hình bình thường từ ứng dụng ngân hàng hiếm khi chứa tên phần mềm thiết kế như Photoshop/Canva."
                        ),
                    }
                )

            # 3. Kiểm tra chênh lệch ngày chỉnh sửa vs ngày chụp gốc trong EXIF
            dt_mod = exif_dict.get("DateTime", "")
            dt_orig = exif_dict.get("DateTimeOriginal", "")
            if dt_mod:
                metadata_summary["exif_datetime"] = dt_mod
            if dt_orig:
                metadata_summary["exif_original"] = dt_orig
            if dt_mod and dt_orig and dt_mod != dt_orig:
                signals.append(
                    {
                        "code": "EXIF_TIMESTAMP_MISMATCH",
                        "severity": "warning",
                        "title_vi": "Thời điểm lưu tệp khác với thời điểm chụp gốc trong EXIF",
                        "detail_vi": f"EXIF gốc: {dt_orig} · Lưu lại lúc: {dt_mod} (có thể đã qua bước mở/chỉnh sửa hoặc lưu lại).",
                    }
                )

            # 4. Ghi nhận trường hợp ảnh thiếu toàn bộ EXIF gốc (rất thường gặp khi gửi qua Zalo/Messenger hoặc xuất từ web)
            if not exif_dict and not software_detected:
                signals.append(
                    {
                        "code": "METADATA_STRIPPED_OR_ABSENT",
                        "severity": "info",
                        "title_vi": "Ảnh không còn siêu dữ liệu gốc (EXIF trống)",
                        "detail_vi": (
                            "Điều này rất bình thường với ảnh gửi qua Zalo/Facebook/Messenger hoặc ảnh chụp màn hình điện thoại; "
                            "KHÔNG phải bằng chứng kết luận ảnh bị làm giả."
                        ),
                    }
                )

            # 5. Kiểm tra kích thước bất thường nhỏ (dễ bị nén mờ che chi tiết font chữ lệch)
            if width < 320 or height < 320:
                signals.append(
                    {
                        "code": "LOW_RESOLUTION_IMAGE",
                        "severity": "info",
                        "title_vi": f"Độ phân giải ảnh thấp ({width}×{height} px)",
                        "detail_vi": "Ảnh độ phân giải thấp khiến mắt thường khó soi nét chữ, dấu mộc đỏ hoặc số tiền bị ghép.",
                    }
                )
    except Exception as exc:
        raise ValueError(f"Không thể đọc định dạng hình ảnh hợp lệ ({type(exc).__name__}).") from exc

    if software_detected or any(s["severity"] == "warning" for s in signals):
        reference_level = "co_dau_hieu_can_kiem_chung_tham_khao"
        reference_label_vi = "Có dấu hiệu chỉnh sửa trong siêu dữ liệu (Chỉ tham khảo — cần kiểm chứng nguồn gốc)"
    elif any(s["code"] == "METADATA_STRIPPED_OR_ABSENT" for s in signals):
        reference_level = "thieu_thong_tin_goc_tham_khao"
        reference_label_vi = "Không còn dữ liệu gốc EXIF (Chỉ tham khảo — không thể kết luận từ ảnh nén)"
    else:
        reference_level = "chua_thay_dau_vet_phan_mem_tham_khao"
        reference_label_vi = "Chưa thấy tên phần mềm chỉnh sửa trong siêu dữ liệu (Chỉ tham khảo — vẫn cần đối chiếu kênh chính thức)"

    return {
        "is_reference_only": True,
        "conclusive_claim": False,
        "doc_type": clean_doc_type,
        "reference_level": reference_level,
        "reference_label_vi": reference_label_vi,
        "disclaimer_vi": MANDATORY_DISCLAIMER_VI,
        "software_detected": software_detected,
        "signals": signals,
        "metadata_summary": metadata_summary,
        "verification_steps_vi": VERIFICATION_GUIDES[clean_doc_type],
    }
