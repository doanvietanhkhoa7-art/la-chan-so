"""
Nền tảng Khảo sát Thực nghiệm Xã hội Pre-test / Post-test & Thang đo SUS (Cấp 9):
- Lưu ẩn danh kết quả khảo sát của 3 nhóm đối tượng: Học sinh (`hoc_sinh`), Phụ huynh/GV (`phu_huynh_gv`), Người cao tuổi (`nguoi_cao_tuoi`)
- Tính chuẩn điểm **SUS (System Usability Scale, 0–100)** theo công thức chuẩn Brooke (1996):
  * Câu lẻ (1,3,5,7,9): `(score - 1)`
  * Câu chẵn (2,4,6,8,10): `(5 - score)`
  * Tổng × 2.5 => thang 0..100 (≥ 80 = Xuất sắc / Grade A)
- Tính kiểm định thống kê thực tế (`Paired t-test` & `Wilcoxon signed-rank` + Cohen's d) bằng `scipy.stats`!
"""

from __future__ import annotations

import csv
import io
import math
from datetime import datetime, timezone
from typing import Any

import numpy as np
from scipy import stats

from app.db.database import _connect
from app.db.turso_sync import replicate_write

GROUP_LABELS_VI = {
    "hoc_sinh": "Học sinh THPT",
    "phu_huynh_gv": "Phụ huynh / Giáo viên",
    "nguoi_cao_tuoi": "Người cao tuổi (≥ 60)",
}

ROUND_LABELS_VI = {
    "round1": "Đợt 1 (Cấp 38 · Mục tiêu N ≥ 100)",
    "round2": "Đợt 2 (Cấp 68 · Mục tiêu N ≥ 300)",
}


def compute_sus_score(sus_answers: list[int]) -> float:
    """Tính điểm System Usability Scale chuẩn Brooke (1996) từ 10 câu (thang 1–5)."""
    if len(sus_answers) != 10:
        raise ValueError("Thang đo SUS bắt buộc gồm đúng 10 câu trả lời (1–5).")
    total = 0.0
    for idx, val in enumerate(sus_answers):
        v = max(1, min(5, int(val)))
        if idx % 2 == 0:  # Câu lẻ 1,3,5,7,9 (tích cực)
            total += v - 1
        else:  # Câu chẵn 2,4,6,8,10 (tiêu cực)
            total += 5 - v
    return round(total * 2.5, 2)


def submit_survey_response(
    *,
    participant_group: str,
    pre_test_score: int,
    post_test_score: int,
    sus_answers: list[int],
    xai_clarity_rating: int = 5,
    feedback_note: str = "",
    consent_agreed: bool = True,
    survey_round: str = "round1",
) -> dict[str, Any]:
    if not consent_agreed:
        raise ValueError("Cần xác nhận đồng thuận tham gia nghiên cứu ẩn danh (không thu thập PII) trước khi gửi phiếu.")
    norm_round = survey_round if survey_round in ROUND_LABELS_VI else "round1"
    sus = compute_sus_score(sus_answers)
    now_iso = datetime.now(timezone.utc).isoformat()
    clean_note = (feedback_note or "").strip()[:500]
    with _connect() as conn:
        cur = conn.execute(
            """
            INSERT INTO survey_responses (
                created_at, participant_group, pre_test_score, post_test_score,
                sus_score, xai_clarity_rating, feedback_note, consent_agreed, survey_round
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now_iso,
                participant_group,
                int(pre_test_score),
                int(post_test_score),
                sus,
                int(xai_clarity_rating),
                clean_note,
                1,
                norm_round,
            ),
        )
        row_id = cur.lastrowid
    if row_id is not None:
        # Không gửi `id` cục bộ để Turso tự tăng AUTOINCREMENT — bảo toàn tuyệt đối các phiếu khảo sát đã thu thập!
        replicate_write(
            """
            INSERT INTO survey_responses (
                created_at, participant_group, pre_test_score, post_test_score,
                sus_score, xai_clarity_rating, feedback_note, consent_agreed, survey_round
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now_iso,
                participant_group,
                int(pre_test_score),
                int(post_test_score),
                sus,
                int(xai_clarity_rating),
                clean_note,
                1,
                norm_round,
            ),
        )
    return {
        "recorded": True,
        "created_at": now_iso,
        "participant_group": participant_group,
        "participant_group_vi": GROUP_LABELS_VI.get(participant_group, participant_group),
        "survey_round": norm_round,
        "consent_agreed": True,
        "pre_test_score": int(pre_test_score),
        "post_test_score": int(post_test_score),
        "improvement_points": int(post_test_score) - int(pre_test_score),
        "sus_score": sus,
        "xai_clarity_rating": int(xai_clarity_rating),
    }


def get_survey_statistics() -> dict[str, Any]:
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT participant_group, pre_test_score, post_test_score,
                   sus_score, xai_clarity_rating, consent_agreed, survey_round
            FROM survey_responses
            """
        ).fetchall()

    n = len(rows)
    if n == 0:
        return {
            "total_participants": 0,
            "status_vi": "Chưa có phiếu khảo sát thực tế nào được ghi nhận (Đợt 1 Cấp 38: N ≥ 100 · Đợt 2 Cấp 68: N ≥ 300).",
            "by_group": {},
            "by_round": {},
            "consent_verified_count": 0,
            "overall": None,
            "statistical_tests": None,
        }

    pre = np.array([float(r["pre_test_score"]) for r in rows])
    post = np.array([float(r["post_test_score"]) for r in rows])
    sus = np.array([float(r["sus_score"]) for r in rows])
    xai = np.array([float(r["xai_clarity_rating"]) for r in rows])
    diff = post - pre
    consent_count = sum(1 for r in rows if int(r["consent_agreed"] if r["consent_agreed"] is not None else 1) == 1)

    stat_tests: dict[str, Any] = {"sample_size": n}
    if n >= 2 and float(np.std(diff, ddof=1)) > 0:
        t_stat, p_val = stats.ttest_rel(post, pre)
        cohen_d = float(np.mean(diff) / np.std(diff, ddof=1))
        stat_tests["paired_t_test"] = {
            "t_statistic": round(float(t_stat), 4),
            "p_value": float(p_val),
            "significant_p_lt_001": bool(p_val < 0.001),
            "cohens_d": round(cohen_d, 4),
        }
        try:
            w_stat, w_p = stats.wilcoxon(post, pre)
            stat_tests["wilcoxon_signed_rank"] = {
                "statistic": round(float(w_stat), 4),
                "p_value": float(w_p),
            }
        except ValueError:
            pass
    else:
        stat_tests["note"] = "Cần tối thiểu 2 phiếu có phương sai khác 0 để tính kiểm định Paired t-test."

    by_group: dict[str, Any] = {}
    for g_key, g_label in GROUP_LABELS_VI.items():
        g_rows = [r for r in rows if r["participant_group"] == g_key]
        if g_rows:
            g_pre = [float(r["pre_test_score"]) for r in g_rows]
            g_post = [float(r["post_test_score"]) for r in g_rows]
            g_sus = [float(r["sus_score"]) for r in g_rows]
            by_group[g_key] = {
                "label_vi": g_label,
                "count": len(g_rows),
                "pre_mean": round(sum(g_pre) / len(g_pre), 2),
                "post_mean": round(sum(g_post) / len(g_post), 2),
                "sus_mean": round(sum(g_sus) / len(g_sus), 2),
            }

    by_round: dict[str, Any] = {}
    for r_key, r_label in ROUND_LABELS_VI.items():
        r_rows = [r for r in rows if (r["survey_round"] or "round1") == r_key]
        if r_rows:
            r_pre = [float(r["pre_test_score"]) for r in r_rows]
            r_post = [float(r["post_test_score"]) for r in r_rows]
            r_sus = [float(r["sus_score"]) for r in r_rows]
            by_round[r_key] = {
                "label_vi": r_label,
                "count": len(r_rows),
                "pre_mean": round(sum(r_pre) / len(r_pre), 2),
                "post_mean": round(sum(r_post) / len(r_post), 2),
                "sus_mean": round(sum(r_sus) / len(r_sus), 2),
            }

    return {
        "total_participants": n,
        "consent_verified_count": consent_count,
        "status_vi": f"Đã ghi nhận {n} phiếu khảo sát hợp lệ (ẩn danh 100% có đồng thuận · Đợt 1 ≥ 100, Đợt 2 ≥ 300).",
        "by_group": by_group,
        "by_round": by_round,
        "overall": {
            "pre_test_mean": round(float(np.mean(pre)), 2),
            "pre_test_std": round(float(np.std(pre, ddof=1)) if n > 1 else 0.0, 2),
            "post_test_mean": round(float(np.mean(post)), 2),
            "post_test_std": round(float(np.std(post, ddof=1)) if n > 1 else 0.0, 2),
            "mean_gain_points": round(float(np.mean(diff)), 2),
            "sus_mean": round(float(np.mean(sus)), 2),
            "xai_clarity_mean": round(float(np.mean(xai)), 2),
        },
        "statistical_tests": stat_tests,
    }


def export_survey_csv() -> str:
    """Cấp 38: Xuất dữ liệu khảo sát ẩn danh 100% (UTF-8 BOM, 0 PII) phục vụ kiểm định SPSS/SciPy."""
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT id, created_at, survey_round, participant_group,
                   pre_test_score, post_test_score, sus_score,
                   xai_clarity_rating, consent_agreed
            FROM survey_responses
            ORDER BY id ASC
            """
        ).fetchall()

    buf = io.StringIO()
    buf.write("\ufeff")  # UTF-8 BOM để mở trực tiếp tiếng Việt chuẩn trong Excel
    writer = csv.writer(buf)
    writer.writerow(
        [
            "anon_id",
            "created_at",
            "survey_round",
            "participant_group",
            "pre_test_score",
            "post_test_score",
            "improvement_points",
            "sus_score",
            "xai_clarity_rating",
            "consent_agreed",
        ]
    )
    for r in rows:
        pre_s = int(r["pre_test_score"])
        post_s = int(r["post_test_score"])
        writer.writerow(
            [
                f"P{int(r['id']):04d}",
                r["created_at"],
                r["survey_round"] or "round1",
                r["participant_group"],
                pre_s,
                post_s,
                post_s - pre_s,
                r["sus_score"],
                r["xai_clarity_rating"],
                int(r["consent_agreed"] if r["consent_agreed"] is not None else 1),
            ]
        )
    return buf.getvalue()
