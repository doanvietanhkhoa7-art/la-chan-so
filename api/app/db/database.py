"""
Lớp quản lý cơ sở dữ liệu SQLite cho Cấp 1:
- Bảng `scans`: Lưu lịch sử & báo cáo chi tiết từng lượt quét
- Bảng `threat_entries`: Lưu URL & hostname đồng bộ từ OpenPhish, URLhaus và mẫu kiểm thử cục bộ
- Bảng `feed_meta`: Lưu metadata trạng thái đồng bộ của từng nguồn tình báo mối đe dọa
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from app.core.config import settings
from app.db.turso_sync import replicate_batch, replicate_write


@contextmanager
def _connect(db_path: Path | None = None) -> Iterator[sqlite3.Connection]:
    target = db_path or settings.resolved_db_path
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), timeout=15.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Path | None = None) -> None:
    """Khởi tạo schema và các chỉ mục tra cứu nhanh."""
    with _connect(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scans (
                scan_id TEXT PRIMARY KEY,
                scanned_at TEXT NOT NULL,
                input_url TEXT NOT NULL,
                final_url TEXT NOT NULL,
                defanged_final_url TEXT NOT NULL,
                registered_domain TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                verdict TEXT NOT NULL,
                verdict_label TEXT NOT NULL,
                result_json TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_scans_scanned_at
                ON scans (scanned_at DESC);

            CREATE TABLE IF NOT EXISTS threat_entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source TEXT NOT NULL,
                url TEXT NOT NULL,
                hostname TEXT NOT NULL,
                category TEXT NOT NULL DEFAULT 'phishing',
                note TEXT DEFAULT ''
            );

            CREATE INDEX IF NOT EXISTS idx_threat_url
                ON threat_entries (url);

            CREATE INDEX IF NOT EXISTS idx_threat_url_lower
                ON threat_entries (LOWER(url));

            CREATE INDEX IF NOT EXISTS idx_threat_hostname
                ON threat_entries (hostname);

            CREATE INDEX IF NOT EXISTS idx_threat_host_lower
                ON threat_entries (LOWER(hostname));

            CREATE INDEX IF NOT EXISTS idx_threat_source
                ON threat_entries (source);

            CREATE TABLE IF NOT EXISTS feed_meta (
                source TEXT PRIMARY KEY,
                entry_count INTEGER NOT NULL DEFAULT 0,
                last_synced_at TEXT,
                status TEXT NOT NULL DEFAULT 'never',
                detail TEXT DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS community_reports (
                report_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                normalized_url TEXT NOT NULL,
                defanged_url TEXT NOT NULL,
                registered_domain TEXT NOT NULL,
                category TEXT NOT NULL,
                reporter_alias TEXT NOT NULL,
                note TEXT DEFAULT '',
                verification_status TEXT NOT NULL,
                ai_risk_score INTEGER NOT NULL,
                verification_note_vi TEXT NOT NULL,
                targeted_brand TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_community_created
                ON community_reports (created_at DESC);

            CREATE TABLE IF NOT EXISTS simulator_scores (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                player_name TEXT NOT NULL,
                school_or_class TEXT NOT NULL,
                correct_count INTEGER NOT NULL,
                total_count INTEGER NOT NULL,
                score_pct INTEGER NOT NULL,
                badge_title TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS survey_responses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                participant_group TEXT NOT NULL,
                pre_test_score INTEGER NOT NULL,
                post_test_score INTEGER NOT NULL,
                sus_score REAL NOT NULL,
                xai_clarity_rating INTEGER NOT NULL,
                feedback_note TEXT DEFAULT '',
                consent_agreed INTEGER NOT NULL DEFAULT 1,
                survey_round TEXT NOT NULL DEFAULT 'round1'
            );

            CREATE TABLE IF NOT EXISTS scan_feedback (
                feedback_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                scan_id TEXT NOT NULL,
                defanged_url TEXT DEFAULT '',
                predicted_verdict TEXT NOT NULL,
                is_accurate INTEGER NOT NULL,
                reported_expected_verdict TEXT DEFAULT '',
                note TEXT DEFAULT ''
            );

            CREATE INDEX IF NOT EXISTS idx_scan_feedback_created
                ON scan_feedback (created_at DESC);

            CREATE TABLE IF NOT EXISTS ab_experiment_results (
                trial_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                variant TEXT NOT NULL,
                participant_group TEXT NOT NULL,
                correct_count INTEGER NOT NULL,
                total_count INTEGER NOT NULL,
                accuracy_pct REAL NOT NULL,
                avg_decision_seconds REAL NOT NULL,
                confidence_rating INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_ab_experiment_created
                ON ab_experiment_results (created_at DESC);

            CREATE TABLE IF NOT EXISTS family_links (
                pair_id TEXT PRIMARY KEY,
                pair_code TEXT UNIQUE NOT NULL,
                created_at TEXT NOT NULL,
                guardian_name TEXT NOT NULL,
                telegram_chat_id TEXT NOT NULL,
                senior_label TEXT NOT NULL,
                consented INTEGER NOT NULL DEFAULT 0,
                alerts_sent_count INTEGER NOT NULL DEFAULT 0,
                last_alert_at TEXT DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS brand_watchlists (
                watch_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                domain TEXT UNIQUE NOT NULL,
                keyword TEXT NOT NULL,
                org_name TEXT NOT NULL,
                contact_channel TEXT DEFAULT '',
                alerts_matched INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS fp_disputes (
                dispute_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                defanged_url TEXT NOT NULL,
                registered_domain TEXT NOT NULL,
                owner_org TEXT NOT NULL,
                contact_email TEXT DEFAULT '',
                reason_vi TEXT DEFAULT '',
                auto_recheck_score INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL,
                resolution_vi TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS api_keys (
                key_id TEXT PRIMARY KEY,
                key_hash TEXT UNIQUE NOT NULL,
                key_prefix TEXT NOT NULL,
                owner_name TEXT NOT NULL,
                organization TEXT NOT NULL,
                created_at TEXT NOT NULL,
                requests_count INTEGER NOT NULL DEFAULT 0,
                is_active INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS ct_alerts (
                alert_id TEXT PRIMARY KEY,
                detected_at TEXT NOT NULL,
                cert_issued_at TEXT NOT NULL,
                detection_delay_seconds REAL NOT NULL,
                hostname TEXT UNIQUE NOT NULL,
                defanged_hostname TEXT NOT NULL,
                registered_domain TEXT NOT NULL,
                issuer TEXT NOT NULL,
                source TEXT NOT NULL,
                matched_brand_id TEXT,
                matched_brand_name TEXT,
                technique TEXT,
                technique_label_vi TEXT,
                risk_score INTEGER NOT NULL,
                ml_probability REAL,
                verdict TEXT NOT NULL,
                official_domains_json TEXT NOT NULL DEFAULT '[]',
                cert_fingerprint TEXT DEFAULT '',
                note_vi TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_ct_alerts_detected
                ON ct_alerts (detected_at DESC);

            CREATE INDEX IF NOT EXISTS idx_ct_alerts_host_lower
                ON ct_alerts (LOWER(hostname));

            CREATE INDEX IF NOT EXISTS idx_ct_alerts_reg_lower
                ON ct_alerts (LOWER(registered_domain));
            """
        )
        # Di trú an toàn cho CSDL cũ đã tồn tại từ v1.0-v1.5 (Cấp 38: consent_agreed & survey_round)
        for alter_sql in (
            "ALTER TABLE survey_responses ADD COLUMN consent_agreed INTEGER NOT NULL DEFAULT 1",
            "ALTER TABLE survey_responses ADD COLUMN survey_round TEXT NOT NULL DEFAULT 'round1'",
        ):
            try:
                conn.execute(alter_sql)
            except sqlite3.OperationalError:
                pass


def _should_replicate(db_path: Path | None) -> bool:
    """Chỉ đồng bộ sang Turso khi ghi vào CSDL chính (tránh test DB độc lập ghi nhầm lên Cloud!)."""
    if db_path is None:
        return True
    try:
        return Path(db_path).resolve() == settings.resolved_db_path.resolve()
    except OSError:
        return False


def save_scan(result_dict: dict[str, Any], db_path: Path | None = None) -> None:
    """Lưu kết quả quét vào bảng `scans` (và đồng bộ bền vững lên Turso Cloud nếu đã cấu hình)."""
    sql = """
        INSERT OR REPLACE INTO scans (
            scan_id, scanned_at, input_url, final_url, defanged_final_url,
            registered_domain, risk_score, verdict, verdict_label, result_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """
    params = (
        result_dict["scan_id"],
        result_dict["scanned_at"],
        result_dict["input_url"],
        result_dict["final_url"],
        result_dict["defanged_final_url"],
        result_dict["dns_info"]["registered_domain"],
        result_dict["risk_score"],
        result_dict["verdict"],
        result_dict["verdict_label"],
        json.dumps(result_dict, ensure_ascii=False),
    )
    with _connect(db_path) as conn:
        conn.execute(sql, params)
    if _should_replicate(db_path):
        replicate_write(sql, params)


def get_scan_by_id(scan_id: str, db_path: Path | None = None) -> dict[str, Any] | None:
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT result_json FROM scans WHERE scan_id = ?", (scan_id,)
        ).fetchone()
        if not row:
            return None
        return json.loads(row["result_json"])


def get_previous_scan_for_url(
    final_url: str,
    registered_domain: str,
    *,
    exclude_scan_id: str = "",
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Cấp 76: Tìm lượt quét gần nhất trước đó của cùng URL hoặc tên miền để so sánh thay đổi theo thời gian."""
    with _connect(db_path) as conn:
        row = conn.execute(
            """
            SELECT result_json FROM scans
            WHERE (LOWER(final_url) = LOWER(?) OR LOWER(registered_domain) = LOWER(?))
              AND scan_id != ?
            ORDER BY scanned_at DESC
            LIMIT 1
            """,
            (final_url, registered_domain, exclude_scan_id),
        ).fetchone()
        if not row:
            return None
        try:
            return json.loads(row["result_json"])
        except json.JSONDecodeError:
            return None


def get_recent_scans(limit: int = 20, db_path: Path | None = None) -> list[dict[str, Any]]:
    with _connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT scan_id, scanned_at, defanged_final_url, registered_domain,
                   risk_score, verdict, verdict_label
            FROM scans
            ORDER BY scanned_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]


def replace_feed_entries(
    source: str,
    entries: list[tuple[str, str, str, str]],
    status: str = "ok",
    detail: str = "",
    db_path: Path | None = None,
) -> int:
    """
    Thay thế toàn bộ dữ liệu của 1 nguồn feed một cách nguyên tử (transaction).
    Mỗi phần tử trong `entries` là tuple: (url, hostname, category, note).
    """
    now_iso = datetime.now(timezone.utc).isoformat()
    with _connect(db_path) as conn:
        conn.execute("DELETE FROM threat_entries WHERE source = ?", (source,))
        if entries:
            conn.executemany(
                """
                INSERT INTO threat_entries (source, url, hostname, category, note)
                VALUES (?, ?, ?, ?, ?)
                """,
                [(source, url, host, cat, note) for (url, host, cat, note) in entries],
            )
        conn.execute(
            """
            INSERT OR REPLACE INTO feed_meta (source, entry_count, last_synced_at, status, detail)
            VALUES (?, ?, ?, ?, ?)
            """,
            (source, len(entries), now_iso, status, detail),
        )
    return len(entries)


def update_feed_error(source: str, detail: str, db_path: Path | None = None) -> None:
    """Ghi nhận lỗi đồng bộ mà vẫn giữ lại dữ liệu cũ nếu có."""
    now_iso = datetime.now(timezone.utc).isoformat()
    with _connect(db_path) as conn:
        existing = conn.execute(
            "SELECT entry_count FROM feed_meta WHERE source = ?", (source,)
        ).fetchone()
        count = int(existing["entry_count"]) if existing else 0
        conn.execute(
            """
            INSERT OR REPLACE INTO feed_meta (source, entry_count, last_synced_at, status, detail)
            VALUES (?, ?, ?, ?, ?)
            """,
            (source, count, now_iso, "error", detail),
        )


def query_threat_matches(
    urls: list[str], hostnames: list[str], db_path: Path | None = None
) -> list[dict[str, str]]:
    """Tra cứu khớp URL chính xác hoặc khớp hostname trong bảng `threat_entries`."""
    clean_urls = list({u.rstrip("/").lower() for u in urls if u})
    clean_urls_with_slash = list({u + "/" for u in clean_urls} | set(clean_urls))
    clean_hosts = list({h.lower() for h in hostnames if h})

    if not clean_urls_with_slash and not clean_hosts:
        return []

    matches: dict[tuple[str, str], dict[str, str]] = {}
    with _connect(db_path) as conn:
        if clean_urls_with_slash:
            placeholders = ",".join("?" for _ in clean_urls_with_slash)
            rows = conn.execute(
                f"""
                SELECT source, url, hostname, category, note
                FROM threat_entries
                WHERE LOWER(url) IN ({placeholders})
                LIMIT 20
                """,
                clean_urls_with_slash,
            ).fetchall()
            for r in rows:
                matches[(r["source"], "url")] = {
                    "source": r["source"],
                    "match_type": "exact_url",
                    "category": r["category"],
                    "note": r["note"] or f"Khớp trực tiếp URL trong nguồn {r['source']}.",
                }

        if clean_hosts:
            placeholders = ",".join("?" for _ in clean_hosts)
            rows = conn.execute(
                f"""
                SELECT source, url, hostname, category, note
                FROM threat_entries
                WHERE LOWER(hostname) IN ({placeholders})
                LIMIT 20
                """,
                clean_hosts,
            ).fetchall()
            for r in rows:
                key = (r["source"], "url")
                if key not in matches:
                    matches[(r["source"], "host")] = {
                        "source": r["source"],
                        "match_type": "hostname",
                        "category": r["category"],
                        "note": r["note"]
                        or f"Tên miền '{r['hostname']}' nằm trong danh sách cảnh báo của {r['source']}.",
                    }

    return list(matches.values())


def get_feed_summary(db_path: Path | None = None) -> tuple[int, list[dict[str, Any]]]:
    with _connect(db_path) as conn:
        total_row = conn.execute("SELECT COUNT(*) AS cnt FROM threat_entries").fetchone()
        total = int(total_row["cnt"]) if total_row else 0
        rows = conn.execute(
            "SELECT source, entry_count, last_synced_at, status, detail FROM feed_meta ORDER BY source"
        ).fetchall()
        return total, [dict(r) for r in rows]


def upsert_ct_alert(
    alert: dict[str, Any], *, max_keep: int = 500, db_path: Path | None = None
) -> None:
    """Lưu hoặc cập nhật 1 cảnh báo sớm từ Certificate Transparency Logs (Cấp 11) và giới hạn dung lượng bảng."""
    upsert_sql = """
        INSERT INTO ct_alerts (
            alert_id, detected_at, cert_issued_at, detection_delay_seconds,
            hostname, defanged_hostname, registered_domain, issuer, source,
            matched_brand_id, matched_brand_name, technique, technique_label_vi,
            risk_score, ml_probability, verdict, official_domains_json,
            cert_fingerprint, note_vi
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(hostname) DO UPDATE SET
            detected_at = excluded.detected_at,
            cert_issued_at = excluded.cert_issued_at,
            detection_delay_seconds = MIN(ct_alerts.detection_delay_seconds, excluded.detection_delay_seconds),
            issuer = excluded.issuer,
            source = excluded.source,
            matched_brand_id = excluded.matched_brand_id,
            matched_brand_name = excluded.matched_brand_name,
            technique = excluded.technique,
            technique_label_vi = excluded.technique_label_vi,
            risk_score = MAX(ct_alerts.risk_score, excluded.risk_score),
            ml_probability = excluded.ml_probability,
            verdict = excluded.verdict,
            official_domains_json = excluded.official_domains_json,
            cert_fingerprint = excluded.cert_fingerprint,
            note_vi = excluded.note_vi
    """
    upsert_params = (
        alert["alert_id"],
        alert["detected_at"],
        alert["cert_issued_at"],
        float(alert["detection_delay_seconds"]),
        alert["hostname"].lower(),
        alert["defanged_hostname"],
        alert["registered_domain"].lower(),
        alert["issuer"],
        alert["source"],
        alert.get("matched_brand_id"),
        alert.get("matched_brand_name"),
        alert.get("technique"),
        alert.get("technique_label_vi"),
        int(alert["risk_score"]),
        alert.get("ml_probability"),
        alert["verdict"],
        json.dumps(alert.get("official_domains") or [], ensure_ascii=False),
        alert.get("cert_fingerprint") or "",
        alert["note_vi"],
    )
    trim_sql = """
        DELETE FROM ct_alerts
        WHERE alert_id NOT IN (
            SELECT alert_id FROM ct_alerts ORDER BY detected_at DESC LIMIT ?
        )
    """
    trim_params = (max(50, int(max_keep)),)
    with _connect(db_path) as conn:
        conn.execute(upsert_sql, upsert_params)
        # Giữ tối đa `max_keep` bản ghi mới nhất để bảo vệ RAM/đĩa trên Cloud Free
        conn.execute(trim_sql, trim_params)
    if _should_replicate(db_path):
        replicate_batch([(upsert_sql, upsert_params), (trim_sql, trim_params)])


def list_ct_alerts(
    *,
    limit: int = 30,
    brand_id: str | None = None,
    source: str | None = None,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if brand_id:
        clauses.append("matched_brand_id = ?")
        params.append(brand_id.strip().lower())
    if source:
        clauses.append("source = ?")
        params.append(source.strip().lower())
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(max(1, min(100, int(limit))))

    with _connect(db_path) as conn:
        rows = conn.execute(
            f"""
            SELECT alert_id, detected_at, cert_issued_at, detection_delay_seconds,
                   hostname, defanged_hostname, registered_domain, issuer, source,
                   matched_brand_id, matched_brand_name, technique, technique_label_vi,
                   risk_score, ml_probability, verdict, official_domains_json,
                   cert_fingerprint, note_vi
            FROM ct_alerts
            {where_sql}
            ORDER BY detected_at DESC
            LIMIT ?
            """,
            params,
        ).fetchall()

    out: list[dict[str, Any]] = []
    for r in rows:
        item = dict(r)
        try:
            item["official_domains"] = json.loads(item.pop("official_domains_json", "[]"))
        except json.JSONDecodeError:
            item["official_domains"] = []
        item["within_60s_kpi"] = float(item["detection_delay_seconds"]) <= 60.0
        out.append(item)
    return out


def query_ct_alert_match(
    hostnames: list[str], db_path: Path | None = None
) -> dict[str, Any] | None:
    """Tra cứu siêu tốc `< 1ms` xem tên miền có nằm trong Hàng đợi Cảnh báo sớm CT Logs (Cấp 11) không."""
    clean = list({h.strip().lower() for h in hostnames if h and h.strip()})
    if not clean:
        return None
    placeholders = ",".join("?" for _ in clean)
    with _connect(db_path) as conn:
        row = conn.execute(
            f"""
            SELECT alert_id, detected_at, cert_issued_at, detection_delay_seconds,
                   hostname, defanged_hostname, registered_domain, issuer, source,
                   matched_brand_name, technique_label_vi, risk_score, note_vi
            FROM ct_alerts
            WHERE LOWER(hostname) IN ({placeholders})
               OR LOWER(registered_domain) IN ({placeholders})
            ORDER BY risk_score DESC, detected_at DESC
            LIMIT 1
            """,
            clean + clean,
        ).fetchone()
    return dict(row) if row else None


def get_ct_alerts_summary(db_path: Path | None = None) -> dict[str, Any]:
    with _connect(db_path) as conn:
        row = conn.execute(
            """
            SELECT COUNT(*) AS total,
                   AVG(detection_delay_seconds) AS avg_delay,
                   SUM(CASE WHEN detection_delay_seconds <= 60.0 THEN 1 ELSE 0 END) AS within_60s
            FROM ct_alerts
            """
        ).fetchone()
        brands_rows = conn.execute(
            """
            SELECT matched_brand_name AS brand, COUNT(*) AS cnt
            FROM ct_alerts
            WHERE matched_brand_name IS NOT NULL AND matched_brand_name != ''
            GROUP BY matched_brand_name
            ORDER BY cnt DESC
            LIMIT 6
            """
        ).fetchall()
    return {
        "stored_alerts_total": int(row["total"] or 0) if row else 0,
        "within_60s_count": int(row["within_60s"] or 0) if row else 0,
        "avg_detection_delay_seconds": round(float(row["avg_delay"]), 2) if (row and row["avg_delay"] is not None) else 0.0,
        "top_targeted_brands": [{"brand": r["brand"], "count": int(r["cnt"])} for r in brands_rows],
    }
