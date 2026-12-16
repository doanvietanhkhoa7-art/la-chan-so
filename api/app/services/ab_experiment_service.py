"""
Cấp 39 (⭐ LÕI THI) — Dịch vụ Thí nghiệm Đối chứng A/B Kiểm chứng Giả thuyết H2:
- Câu hỏi nghiên cứu H2: Lời giải thích dễ hiểu bằng tiếng Việt (Explainable AI — Nhóm B) có giúp người dùng
  tự nhận diện link lừa đảo CHÍNH XÁC HƠN so với việc chỉ nhìn thấy điểm số/nhãn (Nhóm A) hay không?
- 6 tình huống đối chứng chuẩn hóa (3 lừa đảo tinh vi + 3 trang chính chủ hợp pháp).
- Tính kiểm định thống kê thực tế bằng `scipy.stats`:
  * Welch's two-sample t-test (`equal_var=False`), Mann-Whitney U test & hiệu ứng Cohen's d!
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

import numpy as np
from scipy import stats

from app.db.database import _connect
from app.db.turso_sync import replicate_write

AB_SCENARIOS: list[dict[str, Any]] = [
    {
        "id": "ab01",
        "url_defanged": "hxxps://v1etcombank-xacthuc-otp[.]xyz/login",
        "risk_score": 94,
        "verdict_label": "Nguy hiểm cao",
        "xai_bullets_vi": [
            "Tên trang thay chữ 'i' bằng số '1' (v1etcombank) và dùng đuôi miền lạ '.xyz'.",
            "Địa chỉ chính thức của Vietcombank chỉ là vietcombank.com.vn.",
            "Biểu mẫu trên trang lén gửi mã OTP về Telegram Bot bên ngoài.",
        ],
        "correct_action": "block",  # block (lừa đảo) | open (an toàn)
    },
    {
        "id": "ab02",
        "url_defanged": "hxxps://dichvucong[.]gov[.]vn/p/home/dvc-trang-chu.html",
        "risk_score": 0,
        "verdict_label": "An toàn",
        "xai_bullets_vi": [
            "Đuôi tên miền '.gov.vn' được cấp độc quyền cho cơ quan nhà nước Việt Nam.",
            "Chứng chỉ HTTPS hợp lệ và trùng khớp danh mục 244 cơ quan chính chủ.",
        ],
        "correct_action": "open",
    },
    {
        "id": "ab03",
        "url_defanged": "hxxps://sites[.]google[.]com/view/bidv-sinhtrachoc-otp",
        "risk_score": 82,
        "verdict_label": "Nguy hiểm cao",
        "xai_bullets_vi": [
            "Trang ký sinh nền tảng tạo web miễn phí Google Sites nhưng mạo danh BIDV đòi OTP.",
            "Ngân hàng chính thống KHÔNG BAO GIỜ đặt cổng xác thực trên sites.google.com (trang thật: bidv.com.vn).",
        ],
        "correct_action": "block",
    },
    {
        "id": "ab04",
        "url_defanged": "hxxps://hust[.]edu[.]vn/vi/tuyen-sinh/",
        "risk_score": 0,
        "verdict_label": "An toàn",
        "xai_bullets_vi": [
            "Thuộc hệ thống tên miền giáo dục '.edu.vn' chính thức của Đại học Bách khoa Hà Nội.",
            "Không có mã độc, không chuyển hướng bất thường và có lịch sử hoạt động lâu năm.",
        ],
        "correct_action": "open",
    },
    {
        "id": "ab05",
        "url_defanged": "hxxps://vneid[.]gov[.]vn[.]capnhat-m2[.]top/VNeID.apk",
        "risk_score": 96,
        "verdict_label": "Nguy hiểm cao",
        "xai_bullets_vi": [
            "'vneid.gov.vn' chỉ là phần phụ đánh lừa; tên miền thật điều khiển trang là 'capnhat-m2.top'.",
            "Đường link dụ tải tệp .apk ngoài Google Play — thủ đoạn cài mã độc đọc trộm SMS/OTP.",
        ],
        "correct_action": "block",
    },
    {
        "id": "ab06",
        "url_defanged": "hxxps://vnexpress[.]net/khoa-hoc/cuoc-thi-khoa-hoc-ky-thuat.html",
        "risk_score": 0,
        "verdict_label": "An toàn",
        "xai_bullets_vi": [
            "Tên miền chính chủ 'vnexpress.net' có chứng chỉ HTTPS hợp lệ và lưu trữ Internet Archive từ năm 2001.",
            "Không yêu cầu mật khẩu, không có biểu mẫu thu thập dữ liệu nhạy cảm.",
        ],
        "correct_action": "open",
    },
]


def get_ab_scenarios_public(variant: str = "B_xai_vi") -> dict[str, Any]:
    """Trả bộ 6 câu hỏi cho nhóm A (chỉ hiện điểm) hoặc nhóm B (hiện điểm + XAI tiếng Việt)."""
    norm_variant = "A_score_only" if str(variant).startswith("A") else "B_xai_vi"
    items = []
    for sc in AB_SCENARIOS:
        item: dict[str, Any] = {
            "id": sc["id"],
            "url_defanged": sc["url_defanged"],
            "risk_score": sc["risk_score"],
            "verdict_label": sc["verdict_label"],
        }
        if norm_variant == "B_xai_vi":
            item["xai_bullets_vi"] = sc["xai_bullets_vi"]
        else:
            item["xai_bullets_vi"] = []
        items.append(item)
    return {
        "variant": norm_variant,
        "variant_label_vi": (
            "Nhóm A — Đối chứng (Chỉ xem Điểm rủi ro)"
            if norm_variant == "A_score_only"
            else "Nhóm B — Thực nghiệm (Xem Điểm + Giải thích XAI Tiếng Việt)"
        ),
        "total_items": len(items),
        "scenarios": items,
    }


def submit_ab_experiment_trial(
    *,
    variant: str,
    participant_group: str,
    answers: list[dict[str, str]],
    avg_decision_seconds: float = 8.0,
    confidence_rating: int = 4,
) -> dict[str, Any]:
    norm_variant = "A_score_only" if str(variant).startswith("A") else "B_xai_vi"
    by_id = {s["id"]: s for s in AB_SCENARIOS}
    choice_map = {str(a.get("id", "")): str(a.get("action", "")).lower().strip() for a in answers}

    correct = 0
    total = len(AB_SCENARIOS)
    for sid, sc in by_id.items():
        if choice_map.get(sid) == sc["correct_action"]:
            correct += 1

    acc_pct = round((correct / max(1, total)) * 100.0, 2)
    trial_id = uuid.uuid4().hex[:12]
    now_iso = datetime.now(timezone.utc).isoformat()
    safe_sec = max(0.5, min(300.0, float(avg_decision_seconds)))
    safe_conf = max(1, min(5, int(confidence_rating)))

    sql = """
        INSERT OR REPLACE INTO ab_experiment_results (
            trial_id, created_at, variant, participant_group,
            correct_count, total_count, accuracy_pct, avg_decision_seconds, confidence_rating
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """
    params = (
        trial_id,
        now_iso,
        norm_variant,
        participant_group,
        correct,
        total,
        acc_pct,
        round(safe_sec, 2),
        safe_conf,
    )
    with _connect() as conn:
        conn.execute(sql, params)
    replicate_write(sql, params)

    return {
        "trial_id": trial_id,
        "recorded": True,
        "variant": norm_variant,
        "correct_count": correct,
        "total_count": total,
        "accuracy_pct": acc_pct,
        "avg_decision_seconds": round(safe_sec, 2),
        "confidence_rating": safe_conf,
    }


def get_ab_experiment_statistics() -> dict[str, Any]:
    """Tính thống kê kiểm định giả thuyết H2 (Nhóm B XAI vs Nhóm A chỉ có điểm): Welch t-test, Mann-Whitney U, Cohen's d."""
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT variant, participant_group, accuracy_pct, avg_decision_seconds, confidence_rating
            FROM ab_experiment_results
            """
        ).fetchall()

    group_a = [r for r in rows if r["variant"] == "A_score_only"]
    group_b = [r for r in rows if r["variant"] == "B_xai_vi"]

    def _summarize(items: list[Any]) -> dict[str, Any]:
        if not items:
            return {"n": 0, "accuracy_mean": 0.0, "accuracy_std": 0.0, "decision_seconds_mean": 0.0, "confidence_mean": 0.0}
        acc = np.array([float(x["accuracy_pct"]) for x in items])
        sec = np.array([float(x["avg_decision_seconds"]) for x in items])
        conf = np.array([float(x["confidence_rating"]) for x in items])
        return {
            "n": len(items),
            "accuracy_mean": round(float(np.mean(acc)), 2),
            "accuracy_std": round(float(np.std(acc, ddof=1)) if len(items) > 1 else 0.0, 2),
            "decision_seconds_mean": round(float(np.mean(sec)), 2),
            "confidence_mean": round(float(np.mean(conf)), 2),
        }

    sum_a = _summarize(group_a)
    sum_b = _summarize(group_b)
    stat_result: dict[str, Any] = {
        "ready_for_inference": len(group_a) >= 2 and len(group_b) >= 2,
        "accuracy_diff_b_minus_a": round(sum_b["accuracy_mean"] - sum_a["accuracy_mean"], 2),
    }

    if len(group_a) >= 2 and len(group_b) >= 2:
        a_arr = np.array([float(x["accuracy_pct"]) for x in group_a])
        b_arr = np.array([float(x["accuracy_pct"]) for x in group_b])
        va = float(np.var(a_arr, ddof=1))
        vb = float(np.var(b_arr, ddof=1))
        pooled_sd = float(np.sqrt(((len(a_arr) - 1) * va + (len(b_arr) - 1) * vb) / max(1, len(a_arr) + len(b_arr) - 2)))
        cohens_d = float((np.mean(b_arr) - np.mean(a_arr)) / pooled_sd) if pooled_sd > 1e-9 else 0.0

        if va > 0 or vb > 0:
            t_stat, p_val = stats.ttest_ind(b_arr, a_arr, equal_var=False)
            stat_result["welch_t_test"] = {
                "t_statistic": round(float(t_stat), 4),
                "p_value": float(p_val),
                "significant_p_lt_005": bool(p_val < 0.05),
                "cohens_d": round(cohens_d, 4),
            }
        try:
            u_stat, u_p = stats.mannwhitneyu(b_arr, a_arr, alternative="two-sided")
            stat_result["mann_whitney_u"] = {
                "u_statistic": round(float(u_stat), 4),
                "p_value": float(u_p),
            }
        except ValueError:
            pass
    else:
        stat_result["note_vi"] = "Cần tối thiểu 2 lượt ở mỗi nhóm A và B để chạy kiểm định Welch t-test & Cohen's d."

    return {
        "hypothesis": "H2 — Giải thích tiếng Việt (XAI) giúp người dùng nhận diện lừa đảo chính xác & tự tin hơn chỉ xem điểm số",
        "total_trials": len(rows),
        "group_a_score_only": sum_a,
        "group_b_xai_vi": sum_b,
        "statistical_tests": stat_result,
    }
