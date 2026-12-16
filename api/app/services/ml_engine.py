"""
Dịch vụ Suy luận Học máy Zero-Day & Giải thích SHAP thời gian thực (Cấp 6):
- Nạp gói mô hình đã huấn luyện (`api/data/models/url_ml_bundle.joblib`) 1 lần vào RAM (singleton)
- Suy luận xác suất Phishing Zero-Day từ 37 đặc trưng trong `< 20ms` trên CPU
- Tính giá trị **SHAP cục bộ (`shap.TreeExplainer`)** cho TỪNG đường link và dịch sang tiếng Việt dễ hiểu!
"""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import shap

from app.core.config import settings
from app.models.schemas import MlPredictionResult, ShapFeatureImpact

MODEL_BUNDLE_PATH = settings.data_dir / "models" / "url_ml_bundle.joblib"

# Bản dịch tiếng Việt trực quan cho toàn bộ 37 đặc trưng ML khi hiển thị SHAP
FEATURE_LABELS_VI: dict[str, str] = {
    "url_length": "Tổng độ dài đường link",
    "hostname_length": "Độ dài tên miền",
    "registered_domain_length": "Độ dài tên miền gốc",
    "sld_length": "Độ dài tên miền thật (SLD)",
    "subdomain_length": "Độ dài tên miền phụ (Subdomain)",
    "subdomain_depth": "Số tầng tên miền phụ",
    "path_length": "Độ dài đường dẫn (Path)",
    "path_depth": "Độ sâu thư mục đường dẫn",
    "query_length": "Độ dài tham số truy vấn (?...)",
    "query_param_count": "Số lượng tham số truy vấn",
    "dot_count": "Tổng số dấu chấm trong tên miền",
    "hyphen_count_host": "Số dấu gạch ngang '-' trong tên miền",
    "digit_count_host": "Số lượng chữ số trong tên miền",
    "digit_ratio_sld": "Tỷ lệ chữ số trong tên miền thật",
    "special_char_count_url": "Số ký tự đặc biệt trong URL",
    "hostname_entropy": "Độ hỗn loạn Shannon Entropy của tên miền",
    "url_entropy": "Độ hỗn loạn Shannon Entropy toàn URL",
    "hex_encoded_ratio": "Tỷ lệ ký tự mã hóa %xx",
    "has_double_slash_in_path": "Chứa '//' bất thường trong đường dẫn",
    "is_https": "Có sử dụng giao thức HTTPS",
    "is_ip_literal": "Dùng địa chỉ IP trực tiếp thay tên miền",
    "is_punycode": "Dùng mã hóa Punycode (xn--)",
    "has_mixed_script_homograph": "Trộn ký tự đa bảng chữ cái (Homograph)",
    "has_embedded_credentials": "Chứa ký tự '@' đánh lừa tên miền",
    "has_non_standard_port": "Dùng cổng mạng bất thường",
    "is_shortener_domain": "Đi qua dịch vụ rút gọn link",
    "is_high_risk_tld": "Đuôi tên miền nhóm rủi ro cao (.xyz/.top/.click...)",
    "is_trusted_vn_institutional_tld": "Thuộc tên miền Cơ quan Nhà nước / Giáo dục VN (.gov.vn/.edu.vn)",
    "vn_phishing_keyword_count": "Số từ khóa dụ dỗ lừa đảo tiếng Việt",
    "has_suspicious_file_extension": "Đường dẫn tải tệp cài đặt nguy hiểm (.apk/.exe)",
    "has_brand_in_subdomain": "Chứa tên thương hiệu Việt ở phần phụ (Subdomain)",
    "has_brand_in_path": "Chứa tên thương hiệu Việt trong đường dẫn (Path)",
    "brand_impersonation_score": "Điểm phát hiện giả mạo 244 thương hiệu VN",
    "brand_similarity_max": "Độ tương đồng cao nhất với thương hiệu VN",
    "brand_edit_distance_min": "Khoảng cách sai khác ký tự (Damerau-Levenshtein)",
    "has_combosquatting": "Kỹ thuật ghép thương hiệu + từ dụ dỗ (Combosquatting)",
    "has_tld_swap_impersonation": "Kỹ thuật giữ tên thương hiệu nhưng đổi đuôi miền (TLD Swap)",
}


class _MlModelRuntime:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._loaded = False
        self._bundle: dict[str, Any] | None = None
        self._explainer: Any | None = None
        self._load_error: str | None = None

    def ensure_loaded(self) -> bool:
        if self._loaded:
            return self._bundle is not None
        with self._lock:
            if self._loaded:
                return self._bundle is not None
            self._loaded = True
            if not MODEL_BUNDLE_PATH.exists():
                self._load_error = "Chưa có file mô hình ML (hãy chạy ml/train_models.py)."
                return False
            try:
                bundle = joblib.load(MODEL_BUNDLE_PATH)
                self._bundle = bundle
                self._explainer = shap.TreeExplainer(bundle["model"])
                return True
            except Exception as exc:
                self._load_error = str(exc)
                return False

    def reload(self) -> bool:
        with self._lock:
            self._loaded = False
            self._bundle = None
            self._explainer = None
            self._load_error = None
        return self.ensure_loaded()

    @property
    def is_ready(self) -> bool:
        return self.ensure_loaded()

    def predict(self, feature_vector: dict[str, int | float], *, compute_shap: bool = True) -> MlPredictionResult:
        if not self.ensure_loaded() or self._bundle is None:
            return MlPredictionResult(
                executed=False,
                error=self._load_error or "Mô hình ML chưa sẵn sàng.",
            )

        t0 = time.perf_counter()
        feature_names: list[str] = list(self._bundle["feature_names"])
        row_values = [float(feature_vector.get(fname, 0.0)) for fname in feature_names]
        X_df = pd.DataFrame([row_values], columns=feature_names)

        model = self._bundle["model"]
        prob = float(model.predict_proba(X_df)[0, 1])
        ml_score = int(round(max(0.0, min(1.0, prob)) * 100))

        # Tính SHAP cục bộ cho đường link này
        top_shap: list[ShapFeatureImpact] = []
        if compute_shap:
            try:
                if self._explainer is not None:
                    raw_sv = self._explainer.shap_values(X_df)
                    if isinstance(raw_sv, list):
                        sv_vec = np.asarray(raw_sv[1] if len(raw_sv) > 1 else raw_sv[0])[0]
                    else:
                        arr = np.asarray(raw_sv)
                        sv_vec = arr[0, :, 1] if arr.ndim == 3 else arr[0]

                    pairs = [
                        (feature_names[i], float(row_values[i]), float(sv_vec[i]))
                        for i in range(len(feature_names))
                    ]
                    pairs.sort(key=lambda x: -abs(x[2]))
                    for fname, fval, sval in pairs[:5]:
                        if abs(sval) < 0.01:
                            continue
                        top_shap.append(
                            ShapFeatureImpact(
                                feature=fname,
                                label_vi=FEATURE_LABELS_VI.get(fname, fname),
                                value=round(fval, 4),
                                shap_value=round(sval, 4),
                                direction="increase_risk" if sval > 0 else "decrease_risk",
                            )
                        )
            except Exception:
                pass

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        ds_size = int(self._bundle.get("dataset_size", 10000))
        return MlPredictionResult(
            executed=True,
            model_name=str(self._bundle.get("model_name", "LightGBM")),
            model_version=str(self._bundle.get("model_version", "6.0.0")),
            inference_ms=elapsed_ms,
            phishing_probability=round(prob, 4),
            ml_risk_score=ml_score,
            top_shap_factors=top_shap,
            dataset_info=f"VN-SafeURL-10K ({ds_size:,} URL · 37 đặc trưng · SHAP TreeExplainer)",
        )


_RUNTIME = _MlModelRuntime()


def is_ml_model_ready() -> bool:
    return _RUNTIME.is_ready


def reload_ml_model() -> bool:
    return _RUNTIME.reload()


def predict_url_ml(feature_vector: dict[str, int | float], *, compute_shap: bool = True) -> MlPredictionResult:
    return _RUNTIME.predict(feature_vector, compute_shap=compute_shap)
